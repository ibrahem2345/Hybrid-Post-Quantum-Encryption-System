"""Conformance tests for the from-scratch ML-KEM in Algorithms/ml_kem.py.

The reference points are, in order of authority:

1. NIST's ACVP test vectors for FIPS 203 (tests/vectors/, 10 tests from every
   test group): deterministic key generation, deterministic encapsulation,
   decapsulation of valid and modified ciphertexts, and the input checks of
   section 7 on valid and invalid keys.
2. The ML-KEM implementation of the `cryptography` library (OpenSSL), used
   only as a test oracle with random inputs.
3. Mathematical properties of the building blocks (the NTT is a ring
   isomorphism for Z_q[X]/(X^256 + 1), sampling is uniform in [0, q), ...).
"""
import gzip
import hashlib
import json
import os
import random
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from Algorithms import ml_kem
from Algorithms.ml_kem import N, Q

VECTORS = Path(__file__).parent / "vectors"
PARAMS = [ml_kem.ML_KEM_512, ml_kem.ML_KEM_768, ml_kem.ML_KEM_1024]


def load(name):
    with gzip.open(VECTORS / f"{name}.json.gz", "rt") as f:
        return json.load(f)


def cases(name, function=None):
    out = []
    for group in load(name)["testGroups"]:
        if function is not None and group.get("function") != function:
            continue
        p = ml_kem.PARAMETER_SETS[group["parameterSet"]]
        for test in group["tests"]:
            out.append(pytest.param(p, test, id=f"{p.name}-tc{test['tcId']}"))
    return out


def h(s):
    return bytes.fromhex(s)


# ----------------------------------------------------------- NIST ACVP vectors

@pytest.mark.parametrize("p, tc", cases("ML-KEM-keyGen-FIPS203"))
def test_acvp_key_generation(p, tc):
    ek, dk = ml_kem.keygen_internal(h(tc["d"]), h(tc["z"]), p)
    assert ek == h(tc["ek"])
    assert dk == h(tc["dk"])


@pytest.mark.parametrize("p, tc", cases("ML-KEM-encapDecap-FIPS203", "encapsulation"))
def test_acvp_encapsulation(p, tc):
    key, c = ml_kem.encaps(h(tc["ek"]), p, m=h(tc["m"]))
    assert c == h(tc["c"])
    assert key == h(tc["k"])
    assert ml_kem.decaps(h(tc["dk"]), c, p) == key


@pytest.mark.parametrize("p, tc", cases("ML-KEM-encapDecap-FIPS203", "decapsulation"))
def test_acvp_decapsulation(p, tc):
    # testPassed is False for modified ciphertexts; the expected key is then
    # the implicit-rejection key J(z || c), which must be reproduced as well.
    assert ml_kem.decaps(h(tc["dk"]), h(tc["c"]), p) == h(tc["k"])


@pytest.mark.parametrize("p, tc", cases("ML-KEM-encapDecap-FIPS203", "encapsulationKeyCheck"))
def test_acvp_encapsulation_key_check(p, tc):
    assert ml_kem.check_encapsulation_key(h(tc["ek"]), p) is tc["testPassed"]
    if not tc["testPassed"]:
        with pytest.raises(ValueError):
            ml_kem.encaps(h(tc["ek"]), p)


@pytest.mark.parametrize("p, tc", cases("ML-KEM-encapDecap-FIPS203", "decapsulationKeyCheck"))
def test_acvp_decapsulation_key_check(p, tc):
    assert ml_kem.check_decapsulation_key(h(tc["dk"]), p) is tc["testPassed"]
    if not tc["testPassed"]:
        with pytest.raises(ValueError):
            ml_kem.decaps(h(tc["dk"]), bytes(p.ct_size), p)


def test_vectors_cover_every_function_and_parameter_set():
    seen = {(g["parameterSet"], g.get("function", "keyGen"))
            for name in ("ML-KEM-keyGen-FIPS203", "ML-KEM-encapDecap-FIPS203")
            for g in load(name)["testGroups"]}
    for p in PARAMS:
        for function in ("keyGen", "encapsulation", "decapsulation",
                         "encapsulationKeyCheck", "decapsulationKeyCheck"):
            assert (p.name, function) in seen


# --------------------------------------------- the cryptography library as oracle

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem as mlkem_lib
except ImportError:                     # cryptography < 47 has no ML-KEM
    mlkem_lib = None
needs_library = pytest.mark.skipif(mlkem_lib is None, reason="cryptography without ML-KEM support")
LIBRARY = {"ML-KEM-768": "MLKEM768PrivateKey", "ML-KEM-1024": "MLKEM1024PrivateKey"}


@needs_library
@pytest.mark.parametrize("name", sorted(LIBRARY))
@pytest.mark.parametrize("trial", range(3))
def test_library_decapsulates_our_ciphertext(name, trial):
    p = ml_kem.PARAMETER_SETS[name]
    d, z = os.urandom(32), os.urandom(32)
    ek, dk = ml_kem.keygen(p, d, z)
    lib_key = getattr(mlkem_lib, LIBRARY[name]).from_seed_bytes(d + z)   # seed = d || z
    assert lib_key.public_key().public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw) == ek
    key, c = ml_kem.encaps(ek, p)
    assert lib_key.decapsulate(c) == key


@needs_library
@pytest.mark.parametrize("name", sorted(LIBRARY))
@pytest.mark.parametrize("trial", range(3))
def test_we_decapsulate_the_library_ciphertext(name, trial):
    p = ml_kem.PARAMETER_SETS[name]
    d, z = os.urandom(32), os.urandom(32)
    _, dk = ml_kem.keygen(p, d, z)
    lib_key = getattr(mlkem_lib, LIBRARY[name]).from_seed_bytes(d + z)
    lib_secret, c = lib_key.public_key().encapsulate()
    assert ml_kem.decaps(dk, c, p) == lib_secret


@needs_library
@pytest.mark.parametrize("name", sorted(LIBRARY))
def test_implicit_rejection_matches_the_library(name):
    p = ml_kem.PARAMETER_SETS[name]
    d, z = os.urandom(32), os.urandom(32)
    ek, dk = ml_kem.keygen(p, d, z)
    lib_key = getattr(mlkem_lib, LIBRARY[name]).from_seed_bytes(d + z)
    _, c = ml_kem.encaps(ek, p)
    modified = bytearray(c)
    modified[7] ^= 0x10
    assert ml_kem.decaps(dk, bytes(modified), p) == lib_key.decapsulate(bytes(modified))


# ------------------------------------------------------------ KEM behaviour

@pytest.mark.parametrize("p", PARAMS, ids=lambda p: p.name)
def test_sizes_match_table_3_of_fips_203(p):
    expected = {"ML-KEM-512": (800, 1632, 768), "ML-KEM-768": (1184, 2400, 1088),
                "ML-KEM-1024": (1568, 3168, 1568)}[p.name]
    ek, dk = ml_kem.keygen(p)
    key, c = ml_kem.encaps(ek, p)
    assert (len(ek), len(dk), len(c)) == expected == (p.ek_size, p.dk_size, p.ct_size)
    assert len(key) == 32


@pytest.mark.parametrize("p", PARAMS, ids=lambda p: p.name)
def test_round_trips(p):
    ek, dk = ml_kem.keygen(p)
    for _ in range(5):
        key, c = ml_kem.encaps(ek, p)
        assert ml_kem.decaps(dk, c, p) == key


@pytest.mark.parametrize("p", PARAMS, ids=lambda p: p.name)
@pytest.mark.parametrize("position", [0, 100, -1])
def test_modified_ciphertext_gives_the_rejection_key(p, position):
    ek, dk = ml_kem.keygen(p)
    key, c = ml_kem.encaps(ek, p)
    modified = bytearray(c)
    modified[position] ^= 0x01
    rejected = ml_kem.decaps(dk, bytes(modified), p)
    assert rejected != key
    z = dk[-32:]
    assert rejected == ml_kem.J(z + bytes(modified))


@pytest.mark.parametrize("p", PARAMS, ids=lambda p: p.name)
def test_wrong_lengths_are_refused(p):
    ek, dk = ml_kem.keygen(p)
    _, c = ml_kem.encaps(ek, p)
    for bad_c in (c[:-1], c + b"\0"):
        with pytest.raises(ValueError):
            ml_kem.decaps(dk, bad_c, p)
    with pytest.raises(ValueError):
        ml_kem.encaps(ek[:-1], p)
    with pytest.raises(ValueError):
        ml_kem.decaps(dk + b"\0", c, p)


def test_coefficient_of_q_in_the_public_key_is_refused():
    p = ml_kem.ML_KEM_512
    ek, _ = ml_kem.keygen(p)
    coeffs = ml_kem.byte_decode(ek[:384], 12)
    coeffs[0] = Q                                  # valid 12-bit value, but not reduced
    acc = 0
    for i, c in enumerate(coeffs):
        acc |= c << (12 * i)
    bad = acc.to_bytes(384, "little") + ek[384:]
    assert not ml_kem.check_encapsulation_key(bad, p)


def test_key_generation_is_deterministic_in_d_and_z():
    d, z = bytes(range(32)), bytes(range(32, 64))
    assert ml_kem.keygen(ml_kem.ML_KEM_768, d, z) == ml_kem.keygen(ml_kem.ML_KEM_768, d, z)
    assert ml_kem.keygen(ml_kem.ML_KEM_768)[0] != ml_kem.keygen(ml_kem.ML_KEM_768)[0]


# ----------------------------------------------------------- building blocks

def schoolbook_negacyclic(f, g):
    """f * g in Z_q[X]/(X^256 + 1), quadratic time."""
    out = [0] * N
    for i, a in enumerate(f):
        if a:
            for j, b in enumerate(g):
                k = i + j
                if k < N:
                    out[k] = (out[k] + a * b) % Q
                else:
                    out[k - N] = (out[k - N] - a * b) % Q
    return out


@pytest.mark.parametrize("seed", range(5))
def test_ntt_multiplication_is_negacyclic(seed):
    rng = random.Random(seed)
    f = [rng.randrange(Q) for _ in range(N)]
    g = [rng.randrange(Q) for _ in range(N)]
    product = ml_kem.ntt_inv(ml_kem.multiply_ntts(ml_kem.ntt(f), ml_kem.ntt(g)))
    assert product == schoolbook_negacyclic(f, g)


def test_x_to_the_256_is_minus_one():
    # X^128 * X^128 = X^256 = -1 in R_q; v1.0's cyclic NTT gave +1 here.
    x128 = [0] * N
    x128[128] = 1
    product = ml_kem.ntt_inv(ml_kem.multiply_ntts(ml_kem.ntt(x128), ml_kem.ntt(x128)))
    assert product == [Q - 1] + [0] * (N - 1)


@pytest.mark.parametrize("seed", range(5))
def test_ntt_round_trip(seed):
    rng = random.Random(seed)
    f = [rng.randrange(Q) for _ in range(N)]
    assert ml_kem.ntt_inv(ml_kem.ntt(f)) == f


def test_zeta_tables():
    assert pow(ml_kem.ZETA, 128, Q) == Q - 1         # 17 is a primitive 256th root of unity
    assert ml_kem.ZETAS[:4] == [1, 1729, 2580, 3289]  # first entries of Appendix A of FIPS 203
    assert ml_kem.GAMMAS[:4] == [17, 3312, 2761, 568]
    assert ml_kem.N_INV == 3303


@pytest.mark.parametrize("d", [1, 4, 5, 10, 11, 12])
def test_byte_encode_and_decode_are_inverse(d):
    rng = random.Random(d)
    m = Q if d == 12 else 1 << d
    f = [rng.randrange(m) for _ in range(N)]
    encoded = ml_kem.byte_encode(f, d)
    assert len(encoded) == 32 * d
    assert ml_kem.byte_decode(encoded, d) == f


@pytest.mark.parametrize("d", [1, 4, 5, 10, 11])
def test_compression_error_is_bounded(d):
    # FIPS 203, section 4.2.1: |Decompress(Compress(x)) - x mod+- q| <= round(q / 2^(d+1))
    bound = round(Q / 2 ** (d + 1))
    for x in range(Q):
        y = ml_kem.decompress(ml_kem.compress([x], d), d)[0]
        diff = (y - x) % Q
        assert min(diff, Q - diff) <= bound


def test_sample_ntt_uses_rejection_sampling():
    a = ml_kem.sample_ntt(bytes(34))
    assert len(a) == N and all(0 <= x < Q for x in a)
    # A stream whose first 12-bit candidates are >= q must skip them, not reduce them.
    seed = os.urandom(34)
    stream = hashlib.shake_128(seed).digest(840)
    candidates = []
    for i in range(0, 840, 3):
        candidates += [stream[i] + 256 * (stream[i + 1] % 16), stream[i + 1] // 16 + 16 * stream[i + 2]]
    assert ml_kem.sample_ntt(seed) == [c for c in candidates if c < Q][:N]


@pytest.mark.parametrize("eta", [2, 3])
def test_cbd_range_and_mean(eta):
    f = ml_kem.sample_poly_cbd(os.urandom(64 * eta), eta)
    centred = [x if x <= Q // 2 else x - Q for x in f]
    assert all(-eta <= x <= eta for x in centred)
    assert abs(sum(centred) / N) < 0.5
