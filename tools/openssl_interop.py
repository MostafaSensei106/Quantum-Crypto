#!/usr/bin/env python3
"""Independent OpenSSL EVP decoder for the public AEAD and STREAM-v2 formats."""
import ctypes as C
import ctypes.util
import hashlib
import hmac
import sys

lib = C.CDLL(ctypes.util.find_library('crypto') or 'libcrypto.so')
ptr, integer = C.c_void_p, C.c_int
lib.EVP_CIPHER_CTX_new.restype = ptr
lib.EVP_CIPHER_CTX_free.argtypes = [ptr]
lib.EVP_get_cipherbyname.argtypes = [C.c_char_p]
lib.EVP_get_cipherbyname.restype = ptr
lib.EVP_DecryptInit_ex.argtypes = [ptr, ptr, ptr, ptr, ptr]
lib.EVP_DecryptUpdate.argtypes = [ptr, ptr, C.POINTER(integer), ptr, integer]
lib.EVP_DecryptFinal_ex.argtypes = [ptr, ptr, C.POINTER(integer)]
lib.EVP_CIPHER_CTX_ctrl.argtypes = [ptr, integer, integer, ptr]


def decrypt(algorithm, key, nonce, ciphertext, aad):
    assert algorithm in (0, 1) and len(nonce) == 12 and len(ciphertext) >= 16
    ctx = lib.EVP_CIPHER_CTX_new()
    assert ctx
    try:
        cipher = lib.EVP_get_cipherbyname(b'aes-256-gcm' if algorithm == 0 else b'chacha20-poly1305')
        assert cipher and lib.EVP_DecryptInit_ex(ctx, cipher, None, key, nonce) == 1
        size = integer()
        assert lib.EVP_DecryptUpdate(ctx, None, C.byref(size), aad, len(aad)) == 1
        body, tag = ciphertext[:-16], ciphertext[-16:]
        output = C.create_string_buffer(len(body) + 16)
        assert lib.EVP_DecryptUpdate(ctx, output, C.byref(size), body, len(body)) == 1
        written = size.value
        tag_buffer = C.create_string_buffer(tag)
        assert lib.EVP_CIPHER_CTX_ctrl(ctx, 0x11, 16, tag_buffer) == 1  # EVP_CTRL_AEAD_SET_TAG
        assert lib.EVP_DecryptFinal_ex(ctx, C.byref(output, written), C.byref(size)) == 1
        return output.raw[:written + size.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def decode_stream(key, wire):
    assert len(wire) >= 65 and wire[0] == 2 and wire[1] in (0, 1)
    algorithm = wire[1]
    chunk, length = int.from_bytes(wire[2:6], 'big'), int.from_bytes(wire[6:10], 'big')
    assert 1 <= chunk <= 1048576 and length <= 64 * 1024 * 1024
    count = max(1, (length + chunk - 1) // chunk)
    header = wire[:49]
    assert len(wire) == 49 + length + count * 16
    prk = hmac.digest(header[10:42], key, 'sha256')
    derived = hmac.digest(prk, b'Quantum-Crypto/STREAM-BE32/v2/' + bytes([algorithm, 1]), 'sha256')
    output, offset = bytearray(), 49
    for index in range(count):
        last = index == count - 1
        size = (length - index * chunk if last else chunk) + 16
        nonce = header[42:49] + index.to_bytes(4, 'big') + bytes([last])
        output.extend(decrypt(algorithm, derived, nonce, wire[offset:offset + size], header))
        offset += size
    return bytes(output)


if __name__ == '__main__':
    mode, algorithm, key, wire, aad, expected = sys.argv[1:]
    key, wire, aad, expected = map(bytes.fromhex, (key, wire, aad, expected))
    actual = decode_stream(key, wire) if mode == 'stream' else decrypt(int(algorithm), key, wire[:12], wire[12:], aad)
    assert actual == expected, 'Independent plaintext mismatch'
