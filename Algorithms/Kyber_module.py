"""
CRYSTALS-Kyber Core Implementation (Educational Purposes Only)
==============================================================
This code provides a standalone, educational implementation modelled on the
CRYSTALS-Kyber post-quantum Key Encapsulation Mechanism (KEM).

It focuses solely on Kyber's key generation, encapsulation, and decapsulation
functions, designed for clarity and correctness over performance.

WARNING: This is for educational purposes only. Do not use in production!
For production use, rely on audited implementations like those from NIST or PQClean.

Differences from the standard (ML-KEM, FIPS 203), see docs/errata.md, item 5:
- Polynomial multiplication uses a plain 256-point NTT, so it is cyclic
  (modulo X^256 - 1); Kyber works modulo X^256 + 1
- The public matrix is sampled without rejection sampling
- Ciphertext coefficients are compressed but stored in 12 bits each
- Keys and ciphertexts are not interoperable with ML-KEM

Parameter sets (the names identify the parameters; no security level is claimed):
- kyber512:  k=2, η₁=3, η₂=2
- kyber768:  k=3, η₁=2, η₂=2
- kyber1024: k=4, η₁=2, η₂=2
"""
import base64
import os
import hashlib
import secrets
from typing import Tuple, List, Optional
import numpy as np
from dataclasses import dataclass

# --- Kyber Parameters ---
KYBER_N = 256  # Polynomial ring dimension
KYBER_Q = 3329  # Prime modulus (q)
KYBER_SYMBYTES = 32  # Size of shared secret (Kyber outputs 32-byte shared secret K)

# Security levels
@dataclass
class KyberParams:
    """Kyber parameter sets for different security levels"""
    k: int  # Module rank (dimension of vectors/matrices)
    eta1: int  # Noise parameter for secret key and encapsulation randomness (r)
    eta2: int  # Noise parameter for encryption errors (e1, e2)
    du: int  # Compression parameter for polynomial vector u in ciphertext
    dv: int  # Compression parameter for polynomial v in ciphertext

    @classmethod
    def kyber512(cls):
        return cls(k=2, eta1=3, eta2=2, du=10, dv=4)

    @classmethod
    def kyber768(cls):
        return cls(k=3, eta1=2, eta2=2, du=10, dv=4)

    @classmethod
    def kyber1024(cls):
        return cls(k=4, eta1=2, eta2=2, du=11, dv=5)

# --- Polynomial Class ---
class Polynomial:
    """
    Represents a polynomial in the ring Z_q[X]/(X^n - 1) (cyclic; Kyber uses X^n + 1).
    Coefficients are integers modulo KYBER_Q.
    """
    def __init__(self, coeffs: List[int]):
        """Initialize polynomial with a list of KYBER_N coefficients."""
        if len(coeffs) != KYBER_N:
            raise ValueError(f"Polynomial must have exactly {KYBER_N} coefficients, got {len(coeffs)}")
        # All coefficients are reduced modulo KYBER_Q
        self.coeffs = np.array(coeffs, dtype=np.int32) % KYBER_Q

    def __add__(self, other: 'Polynomial') -> 'Polynomial':
        """Adds two polynomials coefficient-wise modulo KYBER_Q."""
        return Polynomial(((self.coeffs + other.coeffs) % KYBER_Q).tolist())

    def __sub__(self, other: 'Polynomial') -> 'Polynomial':
        """Subtracts two polynomials coefficient-wise modulo KYBER_Q."""
        return Polynomial(((self.coeffs - other.coeffs) % KYBER_Q).tolist())

    def __mul__(self, other: 'Polynomial') -> 'Polynomial':
        """
        Multiplies two polynomials using the Number Theoretic Transform (NTT)
        for efficiency, followed by inverse NTT.
        """
        # Convert polynomials to NTT domain
        a_ntt = ntt(self)
        b_ntt = ntt(other)

        # Perform pointwise multiplication in the NTT domain
        c_ntt_coeffs = [
            (int(a_ntt.coeffs[i]) * int(b_ntt.coeffs[i])) % KYBER_Q
            for i in range(KYBER_N)
        ]
        c_ntt = Polynomial(c_ntt_coeffs)

        # Convert the result back from NTT domain
        return intt(c_ntt)

    def compress(self, d: int) -> 'Polynomial':
        """
        Compresses polynomial coefficients from Z_q to d bits.
        This is a lossy compression method used to reduce ciphertext size.
        """
        compressed_coeffs = []
        for coeff in self.coeffs:
            # Scale and round to d bits.
            # (coeff * 2^d + Q/2) / Q is the rounding to nearest integer in [0, 2^d-1]
            coeff_val = int(coeff) % KYBER_Q
            compressed_val = ((coeff_val * (1 << d) + KYBER_Q // 2) // KYBER_Q) % (1 << d)
            compressed_coeffs.append(compressed_val)
        return Polynomial(compressed_coeffs)

    def decompress(self, d: int) -> 'Polynomial':
        """
        Decompresses polynomial coefficients from d bits back to Z_q.
        This is the inverse operation of compression, scaling values back.
        """
        decompressed_coeffs = []
        for coeff in self.coeffs:
            # Scale back to full range, approximately (coeff * Q) / 2^d
            coeff_val = int(coeff) % (1 << d)
            decompressed_val = (coeff_val * KYBER_Q + (1 << (d - 1))) >> d
            decompressed_coeffs.append(decompressed_val)
        return Polynomial(decompressed_coeffs)

    def to_bytes(self) -> bytes:
        """
        Converts the polynomial coefficients into a byte array.
        Each two coefficients (12 bits each) are packed into 3 bytes.
        """
        result = bytearray()
        for i in range(0, KYBER_N, 2):
            # Extract two coefficients
            c0 = int(self.coeffs[i])
            c1 = int(self.coeffs[i+1]) if i+1 < KYBER_N else 0 # Handle odd KYBER_N, though it's 256

            # Pack 12-bit c0 and 12-bit c1 into 3 bytes (24 bits total)
            result.append(c0 & 0xFF)             # Lower 8 bits of c0
            result.append(((c0 >> 8) & 0x0F) |   # Upper 4 bits of c0 (shifted)
                          ((c1 & 0x0F) << 4))    # Lower 4 bits of c1 (shifted)
            result.append((c1 >> 4) & 0xFF)      # Upper 8 bits of c1
        return bytes(result)

    @classmethod
    def from_bytes(cls, data: bytes) -> 'Polynomial':
        """
        Creates a polynomial from a byte array by unpacking 3 bytes into two 12-bit coefficients.
        """
        coeffs = []
        # Process 3 bytes at a time
        for i in range(0, len(data), 3):
            if i + 2 < len(data): # Ensure we have 3 bytes to unpack
                # Unpack c0 (12 bits)
                c0 = data[i] | ((data[i+1] & 0x0F) << 8)
                # Unpack c1 (12 bits)
                c1 = (data[i+1] >> 4) | (data[i+2] << 4)
                coeffs.extend([c0, c1])

        # Pad with zeros if the byte data didn't provide enough coefficients to reach KYBER_N
        while len(coeffs) < KYBER_N:
            coeffs.append(0)

        # Return a new Polynomial instance with the first KYBER_N coefficients
        return cls(coeffs[:KYBER_N])

# --- NTT Implementation ---
def ntt(poly: Polynomial) -> Polynomial:
    """
    Performs the Number Theoretic Transform (NTT) on a polynomial.
    This is an iterative Cooley-Tukey style FFT for finite fields.
    """
    n = KYBER_N
    # Root of unity for NTT in Kyber's modulus Q=3329 and N=256
    # This is a fixed value chosen for efficiency.
    omega = pow(17, (KYBER_Q - 1) // n, KYBER_Q)

    # Copy coefficients to a mutable numpy array
    a = np.array(poly.coeffs, dtype=np.int32)

    # Bit-reverse permutation of array indices
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit: # If the current bit in j is set
            j ^= bit # Clear it
            bit >>= 1 # Move to the next bit
        j ^= bit # Set the next available bit
        if i < j: # Only swap if i is less than j to avoid double swaps
            a[i], a[j] = a[j], a[i]

    # Iterative NTT butterfly operations
    length = 2
    while length <= n: # Loop for each stage of the NTT
        # Calculate the root of unity for this stage's butterflies
        w_len = pow(omega, n // length, KYBER_Q)
        for i in range(0, n, length): # Iterate over blocks
            w = 1 # Current twiddle factor for this block
            for j in range(length // 2): # Iterate within a block
                u = a[i + j]
                v = (a[i + j + length // 2] * w) % KYBER_Q
                a[i + j] = (u + v) % KYBER_Q
                a[i + j + length // 2] = (u - v) % KYBER_Q
                w = (w * w_len) % KYBER_Q # Update twiddle factor
        length <<= 1 # Double the length for the next stage

    return Polynomial(a.tolist())

def intt(poly: Polynomial) -> Polynomial:
    """
    Performs the Inverse Number Theoretic Transform (INTT) on a polynomial.
    """
    n = KYBER_N
    # Inverse root of unity for INTT
    omega_inv = pow(17, KYBER_Q - 1 - (KYBER_Q - 1) // n, KYBER_Q)

    a = np.array(poly.coeffs, dtype=np.int32)

    # Bit-reverse permutation (same as NTT)
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            a[i], a[j] = a[j], a[i]

    # Iterative INTT butterfly operations (similar to NTT with inverse twiddle factors)
    length = 2
    while length <= n:
        w_len = pow(omega_inv, n // length, KYBER_Q)
        for i in range(0, n, length):
            w = 1
            for j in range(length // 2):
                u = a[i + j]
                v = (a[i + j + length // 2] * w) % KYBER_Q
                a[i + j] = (u + v) % KYBER_Q
                a[i + j + length // 2] = (u - v) % KYBER_Q
                w = (w * w_len) % KYBER_Q
        length <<= 1

    # Scale all coefficients by 1/n (modular inverse of n)
    # This is the final step in INTT.
    n_inv = pow(n, KYBER_Q - 2, KYBER_Q) # Using Fermat's Little Theorem for modular inverse
    a = (a * n_inv) % KYBER_Q

    return Polynomial(a.tolist())

# --- Sampling functions ---
def sample_cbd(eta: int, seed: bytes, nonce: int) -> Polynomial:
    """
    Samples a polynomial's coefficients from a Centered Binomial Distribution (CBD).
    This function generates random bits deterministically from a seed and nonce
    using SHAKE-256, then sums 'eta' bits for 'a' and 'eta' bits for 'b',
    and the coefficient is (sum_a - sum_b).
    """
    shake = hashlib.shake_256()
    shake.update(seed)
    shake.update(nonce.to_bytes(1, 'little')) # Nonce to differentiate samples

    # The Kyber specification for PRF and bit extraction is precise.
    # This simplified version extracts a larger block of pseudorandom bytes.
    # We need 2 * eta bits per coefficient (for 'a' and 'b' sums).
    # Total bits needed: KYBER_N * 2 * eta
    # Total bytes needed: (KYBER_N * 2 * eta + 7) // 8 (add 7 for ceiling division)
    prf_output_len = (KYBER_N * 2 * eta + 7) // 8
    prf_output = shake.digest(prf_output_len)

    coeffs = []
    byte_pos = 0 # Current bit position within prf_output

    for _ in range(KYBER_N): # For each coefficient in the polynomial
        a_sum = 0
        b_sum = 0

        # Sum 'eta' bits for 'a_sum'
        for _ in range(eta):
            if byte_pos // 8 < len(prf_output): # Check bounds
                bit = (prf_output[byte_pos // 8] >> (byte_pos % 8)) & 1
                a_sum += bit
                byte_pos += 1
            else:
                # Should not be reached with correct prf_output_len, but as a safeguard
                a_sum += 0

        # Sum 'eta' bits for 'b_sum'
        for _ in range(eta):
            if byte_pos // 8 < len(prf_output): # Check bounds
                bit = (prf_output[byte_pos // 8] >> (byte_pos % 8)) & 1
                b_sum += bit
                byte_pos += 1
            else:
                b_sum += 0

        coeffs.append((a_sum - b_sum) % KYBER_Q) # Calculate coefficient and reduce modulo Q

    return Polynomial(coeffs)

def gen_matrix(seed: bytes, k: int) -> List[List[Polynomial]]:
    """
    Generates the k x k matrix 'A' of polynomials from a given seed.
    Each polynomial A[i][j] is generated deterministically using SHAKE-128
    with the seed and specific indices (i, j).
    """
    A = []
    for i in range(k):
        row = []
        for j in range(k):
            # Use SHAKE-128 with the common seed and a unique (i, j) pair
            shake = hashlib.shake_128()
            shake.update(seed)
            # Kyber specification uses a specific byte encoding for (i, j) for determinism
            shake.update(bytes([j, i])) # Note the order (j, i) as per Kyber's spec for A_ji

            # Generate enough bytes to fill a polynomial.
            # Kyber's actual matrix sampling uses `rej_uniform` to ensure uniformity
            # by rejecting values outside the range, which is more complex.
            # This simplified version directly maps bytes to coefficients.
            poly_bytes_len = KYBER_N * 2 # Two bytes per coefficient for values up to 3328 (Q)
            poly_bytes = shake.digest(poly_bytes_len)

            coeffs = []
            for l in range(KYBER_N):
                # Extract two bytes, convert to integer, and reduce modulo Q
                coeff_val = int.from_bytes(poly_bytes[l*2:(l+1)*2], 'little') % KYBER_Q
                coeffs.append(coeff_val)

            row.append(Polynomial(coeffs))
        A.append(row)

    return A

# --- Kyber Key Structures ---
class KyberPublicKey:
    """Represents a Kyber public key, consisting of a vector of polynomials 't' and a seed 'rho'."""
    def __init__(self, t: List[Polynomial], rho: bytes):
        self.t = t      # Public key vector (list of k polynomials)
        self.rho = rho  # Seed used to generate matrix A (32 bytes)

    def to_bytes(self) -> bytes:
        """Serializes the public key into a byte string."""
        result = bytearray()
        for poly in self.t:
            result.extend(poly.to_bytes()) # Append byte representation of each polynomial in t
        result.extend(self.rho)            # Append the rho seed
        return bytes(result)

class KyberSecretKey:
    """Represents a Kyber secret key, consisting of a vector of polynomials 's' and public key components."""
    def __init__(self, s: List[Polynomial], pk_bytes: bytes, h_pk: bytes, z: bytes):
        self.s = s          # Secret key vector (list of k polynomials)
        self.pk_bytes = pk_bytes # Full serialized public key, used for re-encapsulation
        self.h_pk = h_pk    # Hash of the public key, for shared secret derivation
        self.z = z          # Random value for implicit rejection, for shared secret derivation

    def to_bytes(self) -> bytes:
        """Serializes the secret key into a byte string."""
        result = bytearray()
        for poly in self.s:
            result.extend(poly.to_bytes()) # Append byte representation of each polynomial in s
        result.extend(self.pk_bytes)       # Append the serialized public key
        result.extend(self.h_pk)           # Append hash of public key
        result.extend(self.z)              # Append the random z
        return bytes(result)

class KyberCiphertext:
    """Represents a Kyber ciphertext, consisting of two components: a polynomial vector 'u' and a polynomial 'v'."""
    def __init__(self, u: List[Polynomial], v: Polynomial):
        self.u = u # Ciphertext component u (list of k polynomials, compressed)
        self.v = v # Ciphertext component v (single polynomial, compressed)

    def to_bytes(self) -> bytes:
        """Serializes the ciphertext into a byte string."""
        result = bytearray()
        for poly in self.u:
            result.extend(poly.to_bytes()) # Append byte representation of each polynomial in u
        result.extend(self.v.to_bytes())   # Append byte representation of polynomial v
        return bytes(result)
    def from_bytes(data: bytes, params: KyberParams) -> 'KyberCiphertext':
        """
        Deserializes a ciphertext from a byte string.

        Args:
            data: Byte string containing serialized ciphertext.
            params: Kyber parameter set (to determine 'k' and poly sizes).

        Returns:
            KyberCiphertext instance reconstructed from bytes.
        """
        k = params.k
        poly_len = (KYBER_N * 3 + 1) // 2  # Size of a compressed polynomial

        u = []
        offset = 0
        for _ in range(k):
            poly_bytes = data[offset:offset + poly_len]
            u.append(Polynomial.from_bytes(poly_bytes))
            offset += poly_len

        v_bytes = data[offset:offset + poly_len]
        v = Polynomial.from_bytes(v_bytes)

        return KyberCiphertext(u, v)


# --- Main Kyber KEM Functions ---
def keygen(public_path : str,private_path : str,params: KyberParams = KyberParams.kyber768()) -> Tuple[KyberPublicKey, KyberSecretKey]:
    """
    Generates a Kyber public/secret key pair.
    The public key consists of (t, rho).
    The secret key consists of (s, pk_bytes, h_pk, z).
    """
    # 1. Generate random seeds 'd' (for randomness)
    # and derive 'rho' (for matrix A) and 'sigma' (for s and e polynomials)
    d = os.urandom(32)
    rho = hashlib.sha3_256(d).digest()[:32]
    sigma = hashlib.sha3_256(d + b'\x01').digest()[:32]

    # 2. Generate the public matrix A from 'rho'
    A = gen_matrix(rho, params.k)

    # 3. Sample secret vector 's' (k polynomials) from CBD using 'sigma'
    s = [sample_cbd(params.eta1, sigma, i) for i in range(params.k)]

    # 4. Sample error vector 'e' (k polynomials) from CBD using 'sigma'
    e = [sample_cbd(params.eta1, sigma, params.k + i) for i in range(params.k)]

    # 5. Compute public key vector 't' = A * s + e (matrix-vector multiplication + addition)
    t = []
    for i in range(params.k):
        t_i = Polynomial([0] * KYBER_N) # Initialize result polynomial for this row
        for j in range(params.k):
            # Sum A[i][j] * s[j] (polynomial multiplication)
            t_i = t_i + A[i][j] * s[j]
        t.append(t_i + e[i]) # Add corresponding error polynomial

    # 6. Create Public and Secret Key objects
    pk = KyberPublicKey(t, rho)
    pk_bytes = pk.to_bytes() # Canonical serialized form of public key
    h_pk = hashlib.sha3_256(pk_bytes).digest() # Hash of the public key
    z = os.urandom(32) # Random value for implicit rejection

    sk = KyberSecretKey(s, pk_bytes, h_pk, z)
    # Save keys to text files
    with open(public_path, "wb") as f:
        f.write(pk_bytes)

    with open(private_path, "wb") as f:
        f.write(sk.to_bytes())

    return pk, sk


def encapsulate(public_key_path: str, params: KyberParams = KyberParams.kyber768()) -> Tuple[KyberCiphertext, bytes]:
    """
    Encapsulates a random shared secret (K) for the recipient using their public key,
    which is loaded from the given file path.

    Args:
        public_key_path: Path to the file containing the public key bytes.
        params: Kyber parameter set (default: kyber768).

    Returns:
        Tuple of (KyberCiphertext, shared_secret_K).
    """
    # === 1. Load public key from file ===
    with open(public_key_path, "rb") as f:
        pk_bytes = f.read()

    # Extract 't' and 'rho' from bytes
    k = params.k
    poly_len = (KYBER_N * 3 + 1) // 2
    t = []
    offset = 0
    for _ in range(k):
        t.append(Polynomial.from_bytes(pk_bytes[offset:offset + poly_len]))
        offset += poly_len
    rho = pk_bytes[offset:offset + KYBER_SYMBYTES]
    pk = KyberPublicKey(t, rho)

    # === 2. Continue as normal ===
    m = os.urandom(KYBER_SYMBYTES)
    h_pk = hashlib.sha3_256(pk.to_bytes()).digest()
    shake_g = hashlib.shake_256()
    shake_g.update(m + h_pk)
    coins = shake_g.digest(KYBER_SYMBYTES * 2)

    r_vec = [sample_cbd(params.eta1, coins, i) for i in range(params.k)]
    e1 = [sample_cbd(params.eta2, coins, params.k + i) for i in range(params.k)]
    e2 = sample_cbd(params.eta2, coins, 2 * params.k)

    A = gen_matrix(pk.rho, params.k)

    u = []
    for i in range(params.k):
        u_i = Polynomial([0] * KYBER_N)
        for j in range(params.k):
            u_i = u_i + A[j][i] * r_vec[j]
        u.append((u_i + e1[i]).compress(params.du))

    v = Polynomial([0] * KYBER_N)
    for i in range(params.k):
        v = v + pk.t[i] * r_vec[i]

    m_poly_coeffs = []
    for i in range(KYBER_N):
        byte_idx = i // 8
        bit_idx = i % 8
        bit = (m[byte_idx] >> bit_idx) & 1 if byte_idx < len(m) else 0
        m_poly_coeffs.append(bit * (KYBER_Q // 2))
    m_poly = Polynomial(m_poly_coeffs)

    v = (v + e2 + m_poly).compress(params.dv)

    ct = KyberCiphertext(u, v)
    ct_bytes = ct.to_bytes()


    h_ct = hashlib.sha3_256(ct.to_bytes()).digest()
    shared_secret_K = hashlib.sha3_256(m + h_ct).digest()

    return ct_bytes,shared_secret_K


def decapsulate(secret_key_path: str, ct_path: str, params: KyberParams = KyberParams.kyber768()) -> bytes:
    """
    Decapsulates the shared secret (K) from a received ciphertext using the secret key
    loaded from the given file path. Includes the implicit rejection mechanism.

    Args:
        secret_key_path: Path to the file containing the serialized secret key bytes.
        ct: The KyberCiphertext to decapsulate.
        params: Kyber parameter set (default: kyber768).

    Returns:
        shared_secret_K: The 32-byte shared secret.
    """
    with open(secret_key_path, "rb") as f:
        sk_bytes = f.read()
        # Load ciphertext from file
    with open(ct_path, "rb") as f:
        ct_b64 = f.read()
    ct_bytes = base64.b64decode(ct_b64)

    ct = KyberCiphertext.from_bytes(ct_bytes, params)
    k = params.k
    poly_len = (KYBER_N * 3 + 1) // 2

    # === Deserialize secret key ===
    s = []
    offset = 0
    for _ in range(k):
        s.append(Polynomial.from_bytes(sk_bytes[offset:offset + poly_len]))
        offset += poly_len

    pk_bytes_len = poly_len * k + KYBER_SYMBYTES
    pk_bytes = sk_bytes[offset:offset + pk_bytes_len]
    offset += pk_bytes_len
    h_pk = sk_bytes[offset:offset + KYBER_SYMBYTES]
    offset += KYBER_SYMBYTES
    z = sk_bytes[offset:offset + KYBER_SYMBYTES]

    sk = KyberSecretKey(s, pk_bytes, h_pk, z)

    # === Decapsulation logic ===
    u_decompressed = [poly.decompress(params.du) for poly in ct.u]
    v_decompressed = ct.v.decompress(params.dv)

    mp_poly = v_decompressed
    for i in range(params.k):
        mp_poly = mp_poly - sk.s[i] * u_decompressed[i]

    decoded_m_prime = bytearray(KYBER_SYMBYTES)
    for i in range(KYBER_N):
        byte_idx = i // 8
        bit_idx = i % 8
        if byte_idx < KYBER_SYMBYTES:
            coeff = int(mp_poly.coeffs[i]) % KYBER_Q
            if coeff > KYBER_Q // 2:
                coeff -= KYBER_Q
            bit = 1 if abs(coeff) > KYBER_Q // 4 else 0
            if bit:
                decoded_m_prime[byte_idx] |= (1 << bit_idx)

    shake_g_prime = hashlib.shake_256()
    shake_g_prime.update(bytes(decoded_m_prime) + sk.h_pk)
    coins_prime = shake_g_prime.digest(KYBER_SYMBYTES * 2)

    r_vec_prime = [sample_cbd(params.eta1, coins_prime, i) for i in range(params.k)]
    e1_prime = [sample_cbd(params.eta2, coins_prime, params.k + i) for i in range(params.k)]
    e2_prime = sample_cbd(params.eta2, coins_prime, 2 * params.k)

    pk_rho_from_sk = sk.pk_bytes[-KYBER_SYMBYTES:]
    A_prime = gen_matrix(pk_rho_from_sk, params.k)

    u_prime = []
    for i in range(params.k):
        u_i_prime = Polynomial([0] * KYBER_N)
        for j in range(params.k):
            u_i_prime = u_i_prime + A_prime[j][i] * r_vec_prime[j]
        u_prime.append((u_i_prime + e1_prime[i]).compress(params.du))

    v_prime_poly = Polynomial([0] * KYBER_N)
    t_reconstructed = []
    current_byte_pos = 0
    for _ in range(params.k):
        poly_data = sk.pk_bytes[current_byte_pos: current_byte_pos + poly_len]
        t_reconstructed.append(Polynomial.from_bytes(poly_data))
        current_byte_pos += poly_len

    for i in range(params.k):
        v_prime_poly = v_prime_poly + t_reconstructed[i] * r_vec_prime[i]

    m_prime_poly_coeffs = []
    for i in range(KYBER_N):
        byte_idx = i // 8
        bit_idx = i % 8
        bit = (decoded_m_prime[byte_idx] >> bit_idx) & 1 if byte_idx < len(decoded_m_prime) else 0
        m_prime_poly_coeffs.append(bit * (KYBER_Q // 2))
    m_prime_poly = Polynomial(m_prime_poly_coeffs)

    v_prime = (v_prime_poly + e2_prime + m_prime_poly).compress(params.dv)

    ct_prime = KyberCiphertext(u_prime, v_prime)

    # Compare and hash the ciphertext bytes exactly as received. Re-serialising
    # the parsed ciphertext here would accept other encodings of the same
    # polynomials (a coefficient increased by q, extra trailing bytes).
    if ct_bytes == ct_prime.to_bytes():
        shared_secret_K = hashlib.sha3_256(bytes(decoded_m_prime) + hashlib.sha3_256(ct_bytes).digest()).digest()
    else:
        shared_secret_K = hashlib.sha3_256(sk.z + hashlib.sha3_256(ct_bytes).digest()).digest()

    return shared_secret_K


