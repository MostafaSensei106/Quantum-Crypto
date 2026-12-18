"""Explicit call boundaries and publication eligibility."""
def scope(case, layer):
    if layer.startswith('dart'):
        return 'Public Dart facade; asynchronous bridge scheduling, input/output conversion and result construction included; fixtures and validation excluded.'
    if case['family'] in ('native', 'messaging'):
        return 'Public Rust API; owned input preparation/cloning and orchestration included; fixtures and validation excluded.'
    if case['family'] == 'hkdf':
        return 'Public Rust API; owned input construction and derivation included; validation excluded.'
    if case['family'] == 'seed':
        return ('Public Rust native-key API; derivation context allocation included; master setup and validation excluded.'
                if case['operation']=='DeriveKeyPair' else
                'Rust SeedKeyDerivation core; generation/derivation included; validation excluded.')
    if case['family']=='signature' and case['operation']=='SeededKeyGen':
        return 'Cached signature strategy; canonical seed Vec construction and key generation included; validation excluded.'
    return 'Cached Rust core strategy; borrowed input where supported; fixture construction and validation excluded.'


def latency(row, key):
    if key in ('p90_ns', 'p95_ns', 'p99_ns') and not row.get(key.replace('_ns', '_eligible'), False):
        return '—'
    return f'{row[key] / 1000:,.3f}'


def highlights(rows):
    """Twelve preselected public-path results; never selected by measured speed."""
    specifications = [
        ('kem', 'ML-KEM-512', 'Encapsulate', 0), ('kem', 'ML-KEM-768', 'Encapsulate', 0),
        ('kem', 'ML-KEM-1024', 'Encapsulate', 0), ('signature', 'ML-DSA-44', 'Sign', 1024),
        ('signature', 'ML-DSA-65', 'Sign', 1024), ('signature', 'ML-DSA-87', 'Sign', 1024),
        ('signature', 'SLH-DSA-SHA2-128f', 'Sign', 1024),
        ('signature', 'SLH-DSA-SHAKE-128f', 'Sign', 1024),
        ('aead', 'AES-256-GCM', 'Encrypt', 1048576),
        ('aead', 'XChaCha20-Poly1305', 'Encrypt', 1048576),
        ('hash', 'SHA-256', 'Digest', 1048576),
        ('messaging', 'Sign-then-Encrypt-v3', 'Protect', 1024)]
    return [next(r for r in rows if r['layer'] == 'dart_aot' and
                 (r['family'], r['algorithm'], r['operation'], r['size']) == item) for item in specifications]
