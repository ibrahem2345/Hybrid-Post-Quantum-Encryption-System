"""
Hybrid post-quantum KEM: X25519 + ML-KEM-768, following X-Wing.

A hybrid KEM stays secure as long as at least one of its two components is
secure: X25519 protects against a flaw in the young lattice scheme, ML-KEM-768
protects against a future quantum computer, which would break X25519 with
Shor's algorithm. TLS 1.3 deploys the same pair as the key-exchange group
X25519MLKEM768, where the two shared secrets are concatenated and fed into the
TLS key schedule. A file-encryption tool has no such key schedule, so this
module uses the construction of X-Wing (IETF CFRG Internet-Draft
draft-connolly-cfrg-xwing-kem), a general-purpose KEM in which the two shared
secrets are combined with SHA3-256 together with the X25519 ciphertext and
public key:

    ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)

Binding ct_X and pk_X into the combiner is what keeps the result secure when
X25519 alone is broken; ML-KEM's own ciphertext does not need to be included,
because ML-KEM already binds its shared secret to its ciphertext.

Both components are this project's own code (Algorithms/ml_kem.py and
Algorithms/x25519.py). The tests reproduce the X-Wing test vectors published
with the draft.

Sizes: decapsulation key (seed) 32 bytes, encapsulation key 1216 bytes,
ciphertext 1120 bytes, shared secret 32 bytes.
"""
import hashlib
import os
from typing import Optional, Tuple

from Algorithms import ml_kem, x25519

XWING_LABEL = b"\\.//^\\"          # the 6 ASCII bytes 5c 2e 2f 2f 5e 5c
PARAMS = ml_kem.ML_KEM_768

SEED_SIZE = 32
PUBLIC_KEY_SIZE = PARAMS.ek_size + 32       # 1184 + 32
CIPHERTEXT_SIZE = PARAMS.ct_size + 32       # 1088 + 32
SHARED_SECRET_SIZE = 32


def expand_decapsulation_key(seed: bytes) -> Tuple[bytes, bytes, bytes, bytes]:
    """Derive (dk_M, sk_X, ek_M, pk_X) from the 32-byte private seed."""
    if len(seed) != SEED_SIZE:
        raise ValueError("the hybrid private key is a 32-byte seed")
    expanded = hashlib.shake_256(seed).digest(96)
    ek_m, dk_m = ml_kem.keygen_internal(expanded[0:32], expanded[32:64], PARAMS)
    sk_x = expanded[64:96]
    pk_x = x25519.public_key(sk_x)
    return dk_m, sk_x, ek_m, pk_x


def combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def keygen(seed: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Return (private seed, public key)."""
    seed = os.urandom(SEED_SIZE) if seed is None else seed
    _, _, ek_m, pk_x = expand_decapsulation_key(seed)
    return seed, ek_m + pk_x


def encaps(public_key: bytes, eseed: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Return (shared secret, ciphertext). eseed (64 bytes) makes it deterministic."""
    if len(public_key) != PUBLIC_KEY_SIZE:
        raise ValueError(f"hybrid public key must be {PUBLIC_KEY_SIZE} bytes")
    eseed = os.urandom(64) if eseed is None else eseed
    if len(eseed) != 64:
        raise ValueError("eseed must be 64 bytes")
    ek_m, pk_x = public_key[:PARAMS.ek_size], public_key[PARAMS.ek_size:]
    ek_x = eseed[32:64]
    ct_x = x25519.public_key(ek_x)
    ss_x = x25519.x25519(ek_x, pk_x)
    ss_m, ct_m = ml_kem.encaps(ek_m, PARAMS, m=eseed[0:32])
    return combiner(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def decaps(seed: bytes, ciphertext: bytes) -> bytes:
    """Return the shared secret for a ciphertext produced by encaps()."""
    if len(ciphertext) != CIPHERTEXT_SIZE:
        raise ValueError(f"hybrid ciphertext must be {CIPHERTEXT_SIZE} bytes")
    dk_m, sk_x, _, pk_x = expand_decapsulation_key(seed)
    ct_m, ct_x = ciphertext[:PARAMS.ct_size], ciphertext[PARAMS.ct_size:]
    ss_m = ml_kem.decaps(dk_m, ct_m, PARAMS)
    ss_x = x25519.x25519(sk_x, ct_x)
    return combiner(ss_m, ss_x, ct_x, pk_x)
