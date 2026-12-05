"""
ML-KEM (FIPS 203), written from scratch for study.

This module implements the Module-Lattice-Based Key-Encapsulation Mechanism
standardised by NIST in August 2024 as FIPS 203, for the three parameter sets
ML-KEM-512, ML-KEM-768 and ML-KEM-1024. It follows the algorithms of the
standard step by step, and the numbers in the comments ("Alg. 9") refer to the
algorithm numbers in FIPS 203.

The only primitives taken from the standard library are SHA3-256, SHA3-512,
SHAKE-128 and SHAKE-256 (hashlib), which FIPS 203 itself specifies by
reference to FIPS 202. Everything else (NTT, sampling, encodings, compression,
K-PKE and the Fujisaki-Okamoto transform with implicit rejection) is
implemented here.

Conformance is tested against NIST's ACVP test vectors for key generation,
encapsulation and decapsulation, including the input checks of section 7
(tests/test_ml_kem.py), and against the ML-KEM implementation of the
`cryptography` library, used only as a test oracle.

The code is written for readability, not speed, and it is not constant time:
Python integers, table lookups and data-dependent branches leak timing
information. Do not use it to protect real data.
"""
import hashlib
import os
from dataclasses import dataclass
from typing import List, Optional, Tuple

N = 256          # degree of the ring R_q = Z_q[X]/(X^256 + 1)
Q = 3329         # prime modulus, q = 13 * 256 + 1
ZETA = 17        # primitive 256th root of unity modulo q

Poly = List[int]


@dataclass(frozen=True)
class MLKEMParams:
    """One parameter set of FIPS 203, Table 2."""
    name: str
    k: int      # module rank
    eta1: int   # noise of s, e and y
    eta2: int   # noise of e1 and e2
    du: int     # bits per coefficient of u in the ciphertext
    dv: int     # bits per coefficient of v in the ciphertext

    @property
    def ek_size(self) -> int:
        return 384 * self.k + 32

    @property
    def dk_size(self) -> int:
        return 768 * self.k + 96

    @property
    def ct_size(self) -> int:
        return 32 * (self.du * self.k + self.dv)


ML_KEM_512 = MLKEMParams("ML-KEM-512", k=2, eta1=3, eta2=2, du=10, dv=4)
ML_KEM_768 = MLKEMParams("ML-KEM-768", k=3, eta1=2, eta2=2, du=10, dv=4)
ML_KEM_1024 = MLKEMParams("ML-KEM-1024", k=4, eta1=2, eta2=2, du=11, dv=5)
PARAMETER_SETS = {p.name: p for p in (ML_KEM_512, ML_KEM_768, ML_KEM_1024)}


# --- Hash functions, FIPS 203 section 4.1 -------------------------------------

def G(data: bytes) -> Tuple[bytes, bytes]:
    """G = SHA3-512, split into two 32-byte halves."""
    digest = hashlib.sha3_512(data).digest()
    return digest[:32], digest[32:]


def H(data: bytes) -> bytes:
    """H = SHA3-256."""
    return hashlib.sha3_256(data).digest()


def J(data: bytes) -> bytes:
    """J(s) = SHAKE256(s, 8 * 32), used for implicit rejection."""
    return hashlib.shake_256(data).digest(32)


def PRF(eta: int, s: bytes, b: int) -> bytes:
    """PRF_eta(s, b) = SHAKE256(s || b, 8 * 64 * eta)."""
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


# --- Number-theoretic transform, FIPS 203 section 4.3 ---------------------------

def bit_rev7(i: int) -> int:
    """Reverse the 7 low bits of i."""
    return int(f"{i:07b}"[::-1], 2)


# zeta^BitRev7(i) for i = 0..127 (Appendix A of FIPS 203)
ZETAS = [pow(ZETA, bit_rev7(i), Q) for i in range(128)]
# zeta^(2 BitRev7(i) + 1) for i = 0..127, the moduli of the 128 quadratic factors
GAMMAS = [pow(ZETA, 2 * bit_rev7(i) + 1, Q) for i in range(128)]
N_INV = pow(128, -1, Q)   # 3303; the inverse NTT has 7 layers, hence 1/128


def ntt(f: Poly) -> Poly:
    """Alg. 9: f -> f_hat, the image of f under X^256 + 1 = prod (X^2 - gamma_i)."""
    a = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * a[j + length] % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length //= 2
    return a


def ntt_inv(f_hat: Poly) -> Poly:
    """Alg. 10: the inverse of ntt()."""
    a = list(f_hat)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = zeta * (a[j + length] - t) % Q
        length *= 2
    return [x * N_INV % Q for x in a]


def multiply_ntts(f_hat: Poly, g_hat: Poly) -> Poly:
    """Alg. 11 and 12: product in the NTT domain, 128 products modulo X^2 - gamma."""
    h = [0] * N
    for i in range(128):
        a0, a1 = f_hat[2 * i], f_hat[2 * i + 1]
        b0, b1 = g_hat[2 * i], g_hat[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 % Q * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def poly_add(f: Poly, g: Poly) -> Poly:
    return [(x + y) % Q for x, y in zip(f, g)]


def poly_sub(f: Poly, g: Poly) -> Poly:
    return [(x - y) % Q for x, y in zip(f, g)]


# --- Encoding and compression, FIPS 203 section 4.2.1 ----------------------------

def byte_encode(f: Poly, d: int) -> bytes:
    """Alg. 5: pack 256 integers of d bits each, least significant bit first."""
    acc = 0
    for i, coeff in enumerate(f):
        acc |= coeff << (d * i)
    return acc.to_bytes(32 * d, "little")


def byte_decode(data: bytes, d: int) -> Poly:
    """Alg. 6: unpack 256 integers of d bits; for d = 12 the values are reduced mod q."""
    if len(data) != 32 * d:
        raise ValueError(f"ByteDecode_{d} expects {32 * d} bytes, got {len(data)}")
    acc = int.from_bytes(data, "little")
    mask = (1 << d) - 1
    m = Q if d == 12 else 1 << d
    return [((acc >> (d * i)) & mask) % m for i in range(N)]


def compress(f: Poly, d: int) -> Poly:
    """Compress_d(x) = round((2^d / q) * x) mod 2^d, in integer arithmetic."""
    return [((x << d) + Q // 2) // Q % (1 << d) for x in f]


def decompress(f: Poly, d: int) -> Poly:
    """Decompress_d(y) = round((q / 2^d) * y)."""
    return [(y * Q + (1 << (d - 1))) >> d for y in f]


# --- Sampling, FIPS 203 section 4.2.2 --------------------------------------------

def sample_ntt(seed: bytes) -> Poly:
    """Alg. 7: uniform polynomial in the NTT domain by rejection sampling.

    seed is rho || j || i (34 bytes). hashlib offers no incremental squeeze,
    so the XOF output is requested in growing lengths; because a SHAKE output
    is a prefix of every longer output, this gives the same stream.
    """
    length = 840            # 280 candidates of 3 bytes; enough in almost all cases
    while True:
        stream = hashlib.shake_128(seed).digest(length)
        a: Poly = []
        pos = 0
        while len(a) < N and pos + 3 <= length:
            c0, c1, c2 = stream[pos], stream[pos + 1], stream[pos + 2]
            pos += 3
            d1 = c0 + 256 * (c1 % 16)
            d2 = c1 // 16 + 16 * c2
            if d1 < Q:
                a.append(d1)
            if d2 < Q and len(a) < N:
                a.append(d2)
        if len(a) == N:
            return a
        length *= 2


def sample_poly_cbd(data: bytes, eta: int) -> Poly:
    """Alg. 8: centred binomial distribution with parameter eta from 64 * eta bytes."""
    bits = int.from_bytes(data, "little")
    f = []
    for i in range(N):
        x = sum((bits >> (2 * i * eta + j)) & 1 for j in range(eta))
        y = sum((bits >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        f.append((x - y) % Q)
    return f


def _matrix_a_hat(rho: bytes, k: int) -> List[List[Poly]]:
    """A_hat[i][j] = SampleNTT(rho || j || i), lines 3-7 of Alg. 13."""
    return [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]


# --- K-PKE, FIPS 203 section 5 ---------------------------------------------------

def k_pke_keygen(d: bytes, p: MLKEMParams) -> Tuple[bytes, bytes]:
    """Alg. 13: returns (ek_PKE, dk_PKE)."""
    rho, sigma = G(d + bytes([p.k]))
    nonce = 0
    a_hat = _matrix_a_hat(rho, p.k)
    s = []
    for _ in range(p.k):
        s.append(sample_poly_cbd(PRF(p.eta1, sigma, nonce), p.eta1))
        nonce += 1
    e = []
    for _ in range(p.k):
        e.append(sample_poly_cbd(PRF(p.eta1, sigma, nonce), p.eta1))
        nonce += 1
    s_hat = [ntt(x) for x in s]
    e_hat = [ntt(x) for x in e]
    t_hat = []
    for i in range(p.k):
        acc = [0] * N
        for j in range(p.k):
            acc = poly_add(acc, multiply_ntts(a_hat[i][j], s_hat[j]))
        t_hat.append(poly_add(acc, e_hat[i]))
    ek = b"".join(byte_encode(x, 12) for x in t_hat) + rho
    dk = b"".join(byte_encode(x, 12) for x in s_hat)
    return ek, dk


def k_pke_encrypt(ek: bytes, m: bytes, r: bytes, p: MLKEMParams) -> bytes:
    """Alg. 14: encrypt the 32-byte message m with randomness r."""
    t_hat = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(p.k)]
    rho = ek[384 * p.k:384 * p.k + 32]
    a_hat = _matrix_a_hat(rho, p.k)
    nonce = 0
    y = []
    for _ in range(p.k):
        y.append(sample_poly_cbd(PRF(p.eta1, r, nonce), p.eta1))
        nonce += 1
    e1 = []
    for _ in range(p.k):
        e1.append(sample_poly_cbd(PRF(p.eta2, r, nonce), p.eta2))
        nonce += 1
    e2 = sample_poly_cbd(PRF(p.eta2, r, nonce), p.eta2)
    y_hat = [ntt(x) for x in y]
    u = []
    for i in range(p.k):                      # u = NTT^-1(A_hat^T o y_hat) + e1
        acc = [0] * N
        for j in range(p.k):
            acc = poly_add(acc, multiply_ntts(a_hat[j][i], y_hat[j]))
        u.append(poly_add(ntt_inv(acc), e1[i]))
    mu = decompress(byte_decode(m, 1), 1)
    acc = [0] * N                             # v = NTT^-1(t_hat^T o y_hat) + e2 + mu
    for j in range(p.k):
        acc = poly_add(acc, multiply_ntts(t_hat[j], y_hat[j]))
    v = poly_add(poly_add(ntt_inv(acc), e2), mu)
    c1 = b"".join(byte_encode(compress(x, p.du), p.du) for x in u)
    c2 = byte_encode(compress(v, p.dv), p.dv)
    return c1 + c2


def k_pke_decrypt(dk: bytes, c: bytes, p: MLKEMParams) -> bytes:
    """Alg. 15: recover the 32-byte message."""
    size_u = 32 * p.du
    u = [decompress(byte_decode(c[size_u * i:size_u * (i + 1)], p.du), p.du) for i in range(p.k)]
    v = decompress(byte_decode(c[size_u * p.k:], p.dv), p.dv)
    s_hat = [byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(p.k)]
    acc = [0] * N
    for j in range(p.k):
        acc = poly_add(acc, multiply_ntts(s_hat[j], ntt(u[j])))
    w = poly_sub(v, ntt_inv(acc))
    return byte_encode(compress(w, 1), 1)


# --- ML-KEM, FIPS 203 sections 6 and 7 ---------------------------------------------

def keygen_internal(d: bytes, z: bytes, p: MLKEMParams) -> Tuple[bytes, bytes]:
    """Alg. 16: deterministic key generation from the seeds d and z."""
    ek_pke, dk_pke = k_pke_keygen(d, p)
    ek = ek_pke
    dk = dk_pke + ek + H(ek) + z
    return ek, dk


def encaps_internal(ek: bytes, m: bytes, p: MLKEMParams) -> Tuple[bytes, bytes]:
    """Alg. 17: deterministic encapsulation with the message m; returns (K, c)."""
    key, r = G(m + H(ek))
    c = k_pke_encrypt(ek, m, r, p)
    return key, c


def decaps_internal(dk: bytes, c: bytes, p: MLKEMParams) -> bytes:
    """Alg. 18: decapsulation with implicit rejection."""
    dk_pke = dk[:384 * p.k]
    ek_pke = dk[384 * p.k:768 * p.k + 32]
    h = dk[768 * p.k + 32:768 * p.k + 64]
    z = dk[768 * p.k + 64:768 * p.k + 96]
    m_prime = k_pke_decrypt(dk_pke, c, p)
    key_prime, r_prime = G(m_prime + h)
    key_bar = J(z + c)
    c_prime = k_pke_encrypt(ek_pke, m_prime, r_prime, p)
    # FIPS 203 asks for a constant-time comparison; Python cannot promise one,
    # but the branch below at least does not depend on where c and c' differ.
    if _bytes_equal(c, c_prime):
        return key_prime
    return key_bar


def _bytes_equal(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def check_encapsulation_key(ek: bytes, p: MLKEMParams) -> bool:
    """Section 7.2: type check (length) and modulus check (every coefficient < q)."""
    if len(ek) != p.ek_size:
        return False
    for i in range(p.k):
        chunk = ek[384 * i:384 * (i + 1)]
        if byte_encode(byte_decode(chunk, 12), 12) != chunk:
            return False
    return True


def check_decapsulation_key(dk: bytes, p: MLKEMParams) -> bool:
    """Section 7.3: type check (length) and hash check H(ek) == h."""
    if len(dk) != p.dk_size:
        return False
    ek = dk[384 * p.k:768 * p.k + 32]
    return H(ek) == dk[768 * p.k + 32:768 * p.k + 64]


def keygen(p: MLKEMParams = ML_KEM_768, d: Optional[bytes] = None,
           z: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Alg. 19, ML-KEM.KeyGen: returns (encapsulation key, decapsulation key).

    d and z default to fresh random bytes from os.urandom; passing them makes
    the result deterministic, which the tests use.
    """
    d = os.urandom(32) if d is None else d
    z = os.urandom(32) if z is None else z
    if len(d) != 32 or len(z) != 32:
        raise ValueError("d and z must be 32 bytes each")
    return keygen_internal(d, z, p)


def encaps(ek: bytes, p: MLKEMParams = ML_KEM_768, m: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Alg. 20, ML-KEM.Encaps: returns (shared key K, ciphertext c).

    Raises ValueError if ek fails the input check of section 7.2.
    """
    if not check_encapsulation_key(ek, p):
        raise ValueError(f"invalid {p.name} encapsulation key")
    m = os.urandom(32) if m is None else m
    if len(m) != 32:
        raise ValueError("m must be 32 bytes")
    return encaps_internal(ek, m, p)


def decaps(dk: bytes, c: bytes, p: MLKEMParams = ML_KEM_768) -> bytes:
    """Alg. 21, ML-KEM.Decaps: returns the shared key K.

    Raises ValueError if c or dk fail the input checks of section 7.3. A
    ciphertext of the right length that was modified is not an error: it
    yields a pseudorandom key (implicit rejection).
    """
    if len(c) != p.ct_size:
        raise ValueError(f"{p.name} ciphertext must be {p.ct_size} bytes, got {len(c)}")
    if not check_decapsulation_key(dk, p):
        raise ValueError(f"invalid {p.name} decapsulation key")
    return decaps_internal(dk, c, p)
