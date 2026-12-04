"""Tests for the educational Kyber-style KEM in Algorithms/Kyber_module.py.

The module follows the structure of CRYSTALS-Kyber (module-LWE key pair,
compressed ciphertext, re-encryption check with implicit rejection) but it is
not an implementation of FIPS 203 (ML-KEM) and cannot interoperate with one.
Tests named ``test_known_deviation_*`` pin down the places where it differs
from the standard, so that the documentation can state them precisely.
"""
import base64
import hashlib
import random
from types import SimpleNamespace

import numpy as np
import pytest

from Algorithms import Kyber_module as kyber
from Algorithms.Kyber_module import KYBER_N, KYBER_Q, KyberCiphertext, KyberParams, Polynomial

PARAMETER_SETS = ["kyber512", "kyber768", "kyber1024"]

# Sizes in bytes produced by this implementation.
PUBLIC_KEY_SIZE = {"kyber512": 800, "kyber768": 1184, "kyber1024": 1568}
SECRET_KEY_SIZE = {"kyber512": 1632, "kyber768": 2400, "kyber1024": 3168}
CIPHERTEXT_SIZE = {"kyber512": 1152, "kyber768": 1536, "kyber1024": 1920}
# Ciphertext sizes of ML-KEM-512/768/1024 in FIPS 203, for comparison.
FIPS203_CIPHERTEXT_SIZE = {"kyber512": 768, "kyber768": 1088, "kyber1024": 1568}


# ---------------------------------------------------------------- helpers

def get_params(name):
    return getattr(KyberParams, name)()


def random_polynomial(rng):
    return Polynomial([rng.randrange(KYBER_Q) for _ in range(KYBER_N)])


def centred(coefficients):
    """Map residues modulo q to representatives in (-q/2, q/2]."""
    return [int(c) - KYBER_Q if int(c) > KYBER_Q // 2 else int(c) for c in coefficients]


def apply_to_values(values, method, *args):
    """Run a coefficient-wise Polynomial method over an arbitrary list of values."""
    result = []
    for start in range(0, len(values), KYBER_N):
        chunk = values[start:start + KYBER_N]
        padded = chunk + [0] * (KYBER_N - len(chunk))
        result.extend(getattr(Polynomial(padded), method)(*args).coeffs.tolist()[:len(chunk)])
    return result


def make_keys(directory, params, label="kyber"):
    public_path = str(directory / f"{label}_public.key")
    private_path = str(directory / f"{label}_private.key")
    pk, sk = kyber.keygen(public_path, private_path, params)
    return SimpleNamespace(public_path=public_path, private_path=private_path, pk=pk, sk=sk)


def decapsulate_bytes(directory, private_path, ciphertext, params):
    """decapsulate() expects a file that holds the ciphertext as Base64 text."""
    path = directory / "ciphertext.ct"
    path.write_bytes(base64.b64encode(ciphertext))
    return kyber.decapsulate(private_path, str(path), params)


def flip_bit(data, index):
    changed = bytearray(data)
    changed[index] ^= 0x01
    return bytes(changed)


# ---------------------------------------------------------------- parameters

@pytest.mark.parametrize("name, k, eta1, eta2, du, dv", [
    ("kyber512", 2, 3, 2, 10, 4),
    ("kyber768", 3, 2, 2, 10, 4),
    ("kyber1024", 4, 2, 2, 11, 5),
])
def test_parameter_sets_match_the_kyber_specification(name, k, eta1, eta2, du, dv):
    assert (KYBER_N, KYBER_Q) == (256, 3329)
    params = get_params(name)
    assert (params.k, params.eta1, params.eta2, params.du, params.dv) == (k, eta1, eta2, du, dv)


# ---------------------------------------------------------------- polynomial arithmetic

@pytest.mark.parametrize("length", [0, 255, 257])
def test_polynomial_requires_exactly_256_coefficients(length):
    with pytest.raises(ValueError, match="exactly 256 coefficients"):
        Polynomial([1] * length)


def test_polynomial_coefficients_are_reduced_modulo_q():
    poly = Polynomial([-1, KYBER_Q, KYBER_Q + 1, 5 * KYBER_Q + 7] + [0] * 252)
    assert poly.coeffs[:4].tolist() == [KYBER_Q - 1, 0, 1, 7]


def test_addition_and_subtraction_are_coefficient_wise_modulo_q():
    rng = random.Random(1)
    a, b = random_polynomial(rng), random_polynomial(rng)
    a_list, b_list = a.coeffs.tolist(), b.coeffs.tolist()
    assert (a + b).coeffs.tolist() == [(x + y) % KYBER_Q for x, y in zip(a_list, b_list)]
    assert (a - b).coeffs.tolist() == [(x - y) % KYBER_Q for x, y in zip(a_list, b_list)]
    assert ((a + b) - b).coeffs.tolist() == a_list


def test_ntt_followed_by_intt_is_the_identity():
    rng = random.Random(2)
    polynomials = [random_polynomial(rng) for _ in range(5)]
    polynomials.append(Polynomial([0] * KYBER_N))
    polynomials.append(Polynomial([KYBER_Q - 1] * KYBER_N))
    polynomials.append(Polynomial([1] + [0] * 255))
    polynomials.append(Polynomial([0] * 255 + [1]))
    for poly in polynomials:
        assert kyber.intt(kyber.ntt(poly)).coeffs.tolist() == poly.coeffs.tolist()
        assert kyber.ntt(kyber.intt(poly)).coeffs.tolist() == poly.coeffs.tolist()


def test_known_deviation_ntt_evaluates_at_the_256th_roots_of_unity():
    """The transform is a plain length-256 DFT with omega = 17^13 mod q.

    Its evaluation points omega^i are the 256 roots of X^256 - 1.  FIPS 203
    works modulo X^256 + 1 instead; that polynomial only splits into 128
    quadratic factors modulo q, which is why the NTT of the standard has
    seven layers and a separate base-case multiplication.
    """
    omega = pow(17, (KYBER_Q - 1) // KYBER_N, KYBER_Q)
    assert pow(omega, 256, KYBER_Q) == 1 and pow(omega, 128, KYBER_Q) == KYBER_Q - 1
    powers = [pow(omega, e, KYBER_Q) for e in range(KYBER_N)]

    poly = random_polynomial(random.Random(3))
    coefficients = poly.coeffs.tolist()
    expected = [
        sum(c * powers[(i * j) % KYBER_N] for j, c in enumerate(coefficients)) % KYBER_Q
        for i in range(KYBER_N)
    ]
    assert kyber.ntt(poly).coeffs.tolist() == expected


def test_known_deviation_multiplication_is_cyclic_convolution_mod_x256_minus_1():
    """Polynomial products are reduced modulo X^256 - 1, not X^256 + 1.

    Kyber and FIPS 203 work in Z_q[X]/(X^256 + 1), where X^256 = -1
    (negacyclic convolution).  This implementation multiplies with a plain
    cyclic NTT, so X^256 = +1.  The scheme stays self-consistent, but it is a
    different ring from the standard and keys or ciphertexts are not
    interchangeable with ML-KEM.
    """
    rng = random.Random(4)
    for _ in range(3):
        a, b = random_polynomial(rng), random_polynomial(rng)
        full = np.convolve(a.coeffs.astype(np.int64), b.coeffs.astype(np.int64))  # degree <= 510
        low, high = full[:KYBER_N], np.append(full[KYBER_N:], 0)
        cyclic = ((low + high) % KYBER_Q).tolist()
        negacyclic = ((low - high) % KYBER_Q).tolist()
        product = (a * b).coeffs.tolist()
        assert product == cyclic
        assert product != negacyclic

    # The smallest example: X^255 * X wraps around to +1 (it would be -1 in Kyber).
    x_255 = Polynomial([0] * 255 + [1])
    x_1 = Polynomial([0, 1] + [0] * 254)
    assert (x_255 * x_1).coeffs.tolist() == [1] + [0] * 255


@pytest.mark.parametrize("d", [4, 5, 10, 11])
def test_compress_and_decompress_follow_the_kyber_rounding_formulas(d):
    xs = list(range(KYBER_Q))
    compressed = apply_to_values(xs, "compress", d)
    # Compress_d(x) = round(2^d / q * x) mod 2^d
    assert compressed == [((2 * x * 2**d + KYBER_Q) // (2 * KYBER_Q)) % 2**d for x in xs]

    ys = list(range(2**d))
    decompressed = apply_to_values(ys, "decompress", d)
    # Decompress_d(y) = round(q / 2^d * y)
    assert decompressed == [(2 * y * KYBER_Q + 2**d) // 2**(d + 1) for y in ys]

    # Decompressing and compressing again is exact ...
    assert apply_to_values(decompressed, "compress", d) == ys
    # ... while the other direction loses at most round(q / 2^(d+1)).
    bound = round(KYBER_Q / 2**(d + 1))
    worst = 0
    for x, c in zip(xs, compressed):
        error = (decompressed[c] - x) % KYBER_Q
        worst = max(worst, min(error, KYBER_Q - error))
    assert worst == bound


# ---------------------------------------------------------------- serialisation

def test_polynomial_serialisation_packs_two_12_bit_coefficients_into_3_bytes():
    data = Polynomial([0xABC, 0x123] + [0] * 254).to_bytes()
    assert len(data) == 384
    assert data[:3] == bytes.fromhex("bc3a12")
    assert data[3:] == bytes(381)


def test_polynomial_serialisation_round_trip():
    rng = random.Random(5)
    polynomials = [random_polynomial(rng) for _ in range(5)]
    polynomials.append(Polynomial([KYBER_Q - 1] * KYBER_N))
    for poly in polynomials:
        assert Polynomial.from_bytes(poly.to_bytes()).coeffs.tolist() == poly.coeffs.tolist()


def test_from_bytes_reduces_out_of_range_values_modulo_q():
    # 12 bits can hold 0..4095; values from q upwards are accepted and reduced.
    poly = Polynomial.from_bytes(b"\xff" * 384)
    assert poly.coeffs.tolist() == [4095 - KYBER_Q] * KYBER_N


@pytest.mark.parametrize("name", PARAMETER_SETS)
def test_ciphertext_serialisation_round_trip(name):
    params = get_params(name)
    rng = random.Random(6)
    u = [random_polynomial(rng) for _ in range(params.k)]
    v = random_polynomial(rng)
    data = KyberCiphertext(u, v).to_bytes()
    assert len(data) == CIPHERTEXT_SIZE[name]

    parsed = KyberCiphertext.from_bytes(data, params)
    assert len(parsed.u) == params.k
    assert [p.coeffs.tolist() for p in parsed.u] == [p.coeffs.tolist() for p in u]
    assert parsed.v.coeffs.tolist() == v.coeffs.tolist()
    assert parsed.to_bytes() == data


# ---------------------------------------------------------------- sampling

def reference_cbd(eta, seed, nonce):
    """Centred binomial sampling as in FIPS 203, from SHAKE-256(seed || nonce)."""
    stream = hashlib.shake_256(seed + bytes([nonce])).digest(64 * eta)
    bits = int.from_bytes(stream, "little")
    coefficients = []
    for i in range(KYBER_N):
        x = sum((bits >> (2 * i * eta + j)) & 1 for j in range(eta))
        y = sum((bits >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        coefficients.append((x - y) % KYBER_Q)
    return coefficients


@pytest.mark.parametrize("eta", [2, 3])
def test_sample_cbd_matches_an_independent_reference(eta):
    for seed, nonce in [(bytes(32), 0), (b"\x5a" * 32, 1), (bytes(range(64)), 7), (b"seed", 255)]:
        assert kyber.sample_cbd(eta, seed, nonce).coeffs.tolist() == reference_cbd(eta, seed, nonce)


@pytest.mark.parametrize("eta, probability_of_zero", [(2, 6 / 16), (3, 20 / 64)])
def test_sample_cbd_values_are_small_and_centred(eta, probability_of_zero):
    seed = hashlib.sha256(b"cbd range test").digest()
    values = []
    for nonce in range(20):
        values.extend(centred(kyber.sample_cbd(eta, seed, nonce).coeffs))
    assert len(values) == 20 * KYBER_N
    assert set(values) == set(range(-eta, eta + 1))
    assert abs(sum(values) / len(values)) < 0.1
    assert abs(values.count(0) / len(values) - probability_of_zero) < 0.03


def test_sample_cbd_is_deterministic_and_separated_by_nonce():
    seed = b"\x01" * 32
    first = kyber.sample_cbd(2, seed, 0).coeffs.tolist()
    assert kyber.sample_cbd(2, seed, 0).coeffs.tolist() == first
    assert kyber.sample_cbd(2, seed, 1).coeffs.tolist() != first
    assert kyber.sample_cbd(2, b"\x02" * 32, 0).coeffs.tolist() != first


def test_known_deviation_matrix_entries_are_16_bit_words_reduced_modulo_q():
    """A[i][j] is SHAKE-128(seed || j || i) read as 16-bit words modulo q.

    FIPS 203 samples the matrix by rejection (SampleNTT), which is exactly
    uniform.  Reducing a 16-bit word modulo q is slightly biased towards
    small residues, because 65536 is not a multiple of 3329.
    """
    seed = bytes(range(32))
    k = 3
    matrix = kyber.gen_matrix(seed, k)
    assert len(matrix) == k and all(len(row) == k for row in matrix)
    for i in range(k):
        for j in range(k):
            stream = hashlib.shake_128(seed + bytes([j, i])).digest(2 * KYBER_N)
            expected = [int.from_bytes(stream[2 * n:2 * n + 2], "little") % KYBER_Q
                        for n in range(KYBER_N)]
            assert matrix[i][j].coeffs.tolist() == expected
    assert matrix[0][1].coeffs.tolist() != matrix[1][0].coeffs.tolist()
    assert kyber.gen_matrix(bytes(32), k)[0][0].coeffs.tolist() != matrix[0][0].coeffs.tolist()


# ---------------------------------------------------------------- key generation

@pytest.mark.parametrize("name", PARAMETER_SETS)
def test_keygen_writes_key_files_with_the_expected_layout(tmp_path, name):
    params = get_params(name)
    keys = make_keys(tmp_path, params)
    with open(keys.public_path, "rb") as f:
        public_bytes = f.read()
    with open(keys.private_path, "rb") as f:
        secret_bytes = f.read()

    assert len(public_bytes) == PUBLIC_KEY_SIZE[name] == 384 * params.k + 32
    assert len(secret_bytes) == SECRET_KEY_SIZE[name] == 768 * params.k + 96
    assert keys.pk.to_bytes() == public_bytes
    assert keys.sk.to_bytes() == secret_bytes

    # Secret key file: s || public key || SHA3-256(public key) || z
    s_end = 384 * params.k
    pk_end = s_end + len(public_bytes)
    assert secret_bytes[s_end:pk_end] == public_bytes
    assert secret_bytes[pk_end:pk_end + 32] == hashlib.sha3_256(public_bytes).digest()
    assert secret_bytes[pk_end + 32:] == keys.sk.z and len(keys.sk.z) == 32

    # The secret polynomials are small: coefficients lie in [-eta1, eta1].
    for i in range(params.k):
        s_i = Polynomial.from_bytes(secret_bytes[384 * i:384 * (i + 1)])
        assert max(abs(c) for c in centred(s_i.coeffs)) <= params.eta1


@pytest.mark.parametrize("name", PARAMETER_SETS)
def test_public_key_is_a_module_lwe_sample(tmp_path, name):
    """t = A*s + e with a small error e, for the matrix A derived from rho."""
    params = get_params(name)
    keys = make_keys(tmp_path, params)
    matrix = kyber.gen_matrix(keys.pk.rho, params.k)
    for i in range(params.k):
        error = keys.pk.t[i]
        for j in range(params.k):
            error = error - matrix[i][j] * keys.sk.s[j]
        small = centred(error.coeffs)
        assert max(abs(c) for c in small) <= params.eta1
        assert any(small)


def test_keygen_is_randomised(tmp_path):
    params = get_params("kyber512")
    first = make_keys(tmp_path, params, "first")
    second = make_keys(tmp_path, params, "second")
    assert first.pk.to_bytes() != second.pk.to_bytes()
    assert first.sk.to_bytes() != second.sk.to_bytes()


def test_default_parameter_set_is_kyber768(tmp_path):
    # Quirk: the functions default to kyber768, while the application always
    # passes kyber1024 explicitly.  Both sides must use the same set.
    public_path, private_path = str(tmp_path / "pk"), str(tmp_path / "sk")
    kyber.keygen(public_path, private_path)
    with open(public_path, "rb") as f:
        assert len(f.read()) == PUBLIC_KEY_SIZE["kyber768"]
    ciphertext, secret = kyber.encapsulate(public_path)
    assert len(ciphertext) == CIPHERTEXT_SIZE["kyber768"]
    ct_path = tmp_path / "ct"
    ct_path.write_bytes(base64.b64encode(ciphertext))
    assert kyber.decapsulate(private_path, str(ct_path)) == secret


# ---------------------------------------------------------------- encapsulation and decapsulation

@pytest.mark.parametrize("name", PARAMETER_SETS)
def test_round_trip(tmp_path, name):
    params = get_params(name)
    keys = make_keys(tmp_path, params)
    for _ in range(3):
        ciphertext, secret = kyber.encapsulate(keys.public_path, params)
        assert isinstance(ciphertext, bytes) and isinstance(secret, bytes)
        assert len(secret) == 32
        assert decapsulate_bytes(tmp_path, keys.private_path, ciphertext, params) == secret


@pytest.mark.parametrize("name", PARAMETER_SETS)
def test_known_deviation_ciphertext_coefficients_are_stored_in_12_bits(tmp_path, name):
    """Compressed coefficients are written with 12 bits instead of du/dv bits.

    Every coefficient of u is below 2^du and every coefficient of v below
    2^dv, as in Kyber, but they are serialised like uncompressed values.  A
    ciphertext is therefore 384*(k+1) bytes instead of 32*(du*k + dv).
    """
    params = get_params(name)
    keys = make_keys(tmp_path, params)
    ciphertext, _ = kyber.encapsulate(keys.public_path, params)

    assert len(ciphertext) == CIPHERTEXT_SIZE[name] == 384 * (params.k + 1)
    assert 32 * (params.du * params.k + params.dv) == FIPS203_CIPHERTEXT_SIZE[name]

    parsed = KyberCiphertext.from_bytes(ciphertext, params)
    assert all(int(p.coeffs.max()) < 2**params.du for p in parsed.u)
    assert int(parsed.v.coeffs.max()) < 2**params.dv


def test_encapsulation_is_randomised(tmp_path):
    params = get_params("kyber768")
    keys = make_keys(tmp_path, params)
    first_ct, first_secret = kyber.encapsulate(keys.public_path, params)
    second_ct, second_secret = kyber.encapsulate(keys.public_path, params)
    assert first_ct != second_ct
    assert first_secret != second_secret
    assert decapsulate_bytes(tmp_path, keys.private_path, first_ct, params) == first_secret
    assert decapsulate_bytes(tmp_path, keys.private_path, second_ct, params) == second_secret


def test_known_deviation_shared_secret_is_sha3_of_message_and_ciphertext_hash(tmp_path, monkeypatch):
    """K = SHA3-256(m || SHA3-256(ciphertext)) for the random 32-byte message m.

    With m fixed the encapsulation is deterministic, as the re-encryption
    check in decapsulation requires.  FIPS 203 derives the key differently:
    there (K, r) = SHA3-512(m || H(ek)) and K is used directly.
    """
    params = get_params("kyber1024")
    keys = make_keys(tmp_path, params)
    message = bytes([0x42]) * 32
    monkeypatch.setattr(kyber, "os", SimpleNamespace(urandom=lambda size: message[:size]))

    ciphertext, secret = kyber.encapsulate(keys.public_path, params)
    assert kyber.encapsulate(keys.public_path, params) == (ciphertext, secret)
    assert secret == hashlib.sha3_256(message + hashlib.sha3_256(ciphertext).digest()).digest()
    assert decapsulate_bytes(tmp_path, keys.private_path, ciphertext, params) == secret


@pytest.mark.parametrize("name", PARAMETER_SETS)
@pytest.mark.parametrize("position", ["first", "middle", "last"])
def test_tampered_ciphertext_is_rejected_implicitly(tmp_path, name, position):
    """A modified ciphertext gives a different secret instead of an error."""
    params = get_params(name)
    keys = make_keys(tmp_path, params)
    ciphertext, secret = kyber.encapsulate(keys.public_path, params)
    index = {"first": 0, "middle": len(ciphertext) // 2, "last": len(ciphertext) - 1}[position]
    tampered = flip_bit(ciphertext, index)

    rejected = decapsulate_bytes(tmp_path, keys.private_path, tampered, params)
    assert isinstance(rejected, bytes) and len(rejected) == 32
    assert rejected != secret
    # The rejection value is deterministic, not freshly random.
    assert decapsulate_bytes(tmp_path, keys.private_path, tampered, params) == rejected


def test_rejection_secret_is_derived_from_z_and_the_ciphertext(tmp_path):
    params = get_params("kyber1024")
    keys = make_keys(tmp_path, params)
    ciphertext, _ = kyber.encapsulate(keys.public_path, params)
    tampered = flip_bit(ciphertext, 0)
    rejected = decapsulate_bytes(tmp_path, keys.private_path, tampered, params)
    assert rejected == hashlib.sha3_256(keys.sk.z + hashlib.sha3_256(tampered).digest()).digest()


def test_truncated_ciphertext_is_rejected_implicitly(tmp_path):
    # Missing bytes are read as zero coefficients; no exception is raised.
    params = get_params("kyber1024")
    keys = make_keys(tmp_path, params)
    ciphertext, secret = kyber.encapsulate(keys.public_path, params)
    rejected = decapsulate_bytes(tmp_path, keys.private_path, ciphertext[:-384], params)
    assert len(rejected) == 32 and rejected != secret


@pytest.mark.parametrize("name", PARAMETER_SETS)
def test_decapsulation_with_another_secret_key_gives_a_different_secret(tmp_path, name):
    params = get_params(name)
    receiver = make_keys(tmp_path, params, "receiver")
    outsider = make_keys(tmp_path, params, "outsider")
    ciphertext, secret = kyber.encapsulate(receiver.public_path, params)
    other = decapsulate_bytes(tmp_path, outsider.private_path, ciphertext, params)
    assert len(other) == 32 and other != secret


# ---------------------------------------------------------------- recorded defect

@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="decapsulate() re-serialises the parsed ciphertext before comparing "
                          "and hashing it, so a byte string that parses to the same polynomials "
                          "(a coefficient increased by q, or extra trailing bytes) is accepted "
                          "and yields the original shared secret")
@pytest.mark.parametrize("variant", ["coefficient_plus_q", "trailing_bytes"])
def test_non_canonical_ciphertext_encodings_are_rejected(tmp_path, variant):
    params = get_params("kyber1024")
    keys = make_keys(tmp_path, params)
    ciphertext, secret = kyber.encapsulate(keys.public_path, params)

    if variant == "coefficient_plus_q":
        # The first coefficient of v is below 2^dv = 32, so adding q = 3329
        # still fits into its 12-bit field.
        offset = 384 * params.k
        coefficient = ciphertext[offset] | ((ciphertext[offset + 1] & 0x0F) << 8)
        raw = coefficient + KYBER_Q
        modified = bytearray(ciphertext)
        modified[offset] = raw & 0xFF
        modified[offset + 1] = (modified[offset + 1] & 0xF0) | (raw >> 8)
        modified = bytes(modified)
    else:
        modified = ciphertext + b"\x00"

    assert modified != ciphertext
    assert decapsulate_bytes(tmp_path, keys.private_path, modified, params) != secret
