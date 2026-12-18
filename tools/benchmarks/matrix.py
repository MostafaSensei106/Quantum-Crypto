"""Versioned, explicit benchmark matrix shared by both measurement layers."""

def build_matrix():
    cases=[]
    def add(family, algorithm, operation, size=0, chunk=0, expensive=False):
        slug=f'{family}__{algorithm}__{operation}__{size}__{chunk}'.replace('/','-')
        cases.append(dict(id=slug,family=family,algorithm=algorithm,operation=operation,
                          size=size,chunk=chunk,expensive=expensive))
    for rank in (512,768,1024):
        for op in ('KeyGen','Encapsulate','Decapsulate','Roundtrip','SeededKeyGen'):
            add('kem',f'ML-KEM-{rank}',op)
    for rank in (44,65,87):
        for op in ('KeyGen','Sign','Verify','Roundtrip'):
            add('signature',f'ML-DSA-{rank}',op,1024)
    for hash_family in ('SHA2','SHAKE'):
        for rank in (128,192,256):
            for tradeoff in ('f','s'):
                for op in ('KeyGen','Sign','Verify','Roundtrip'):
                    add('signature',f'SLH-DSA-{hash_family}-{rank}{tradeoff}',op,1024,expensive=True)
    for algorithm in ('ML-DSA-65','SLH-DSA-SHAKE-128f'):
        for op in ('SeededKeyGen','SignDeterministic','SignPrehashed','VerifyPrehashed'):
            add('signature',algorithm,op,1024,expensive=algorithm.startswith('SLH'))
    for rank in (512,768,1024):
        for op in ('KeyGen','Encapsulate','Decapsulate','Roundtrip'):
            add('hybrid',f'ML-KEM-{rank}+X25519',op)
    for algorithm in ('AES-256-GCM','ChaCha20-Poly1305','XChaCha20-Poly1305'):
        for size in (64,1024,65536,1048576):
            for op in ('Encrypt','Decrypt'):
                add('aead',algorithm,op,size)
        for chunk in (4096,65536):
            for op in ('Encrypt','Decrypt'):
                add('stream',algorithm,op,1048576,chunk)
        for size in (1024,1048576):
            for op in ('Encrypt','Decrypt'):
                add('native',algorithm,op,size)
    for algorithm in ('HKDF-SHA256','HKDF-SHA384','HKDF-SHA512'):
        add('hkdf',algorithm,'Derive',32)
    for algorithm in ('SHA-224','SHA-256','SHA-384','SHA-512','SHA-512/224','SHA-512/256',
                      'SHA3-224','SHA3-256','SHA3-384','SHA3-512','SHAKE128','SHAKE256'):
        for size in (1024,1048576):
            add('hash',algorithm,'Digest',size)
    for algorithm in ('Sign-then-Encrypt-v3','Encrypt-then-Sign-v3'):
        for op in ('Protect','Open'):
            add('messaging',algorithm,op,1024)
    for op in ('Sign','SignDeterministic','SignPrehashed'):
        add('native','ML-DSA-65',op,1024)
    add('seed','OS-CSPRNG','Generate',32)
    add('seed','HKDF-SHA256','DeriveBytes',32)
    for algorithm in ('ML-KEM-768','ML-DSA-65','SLH-DSA-SHAKE-128f'):
        add('seed',algorithm,'DeriveKeyPair',expensive=algorithm.startswith('SLH'))
    assert len({c['id'] for c in cases})==len(cases)
    return cases
