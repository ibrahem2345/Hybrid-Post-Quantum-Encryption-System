import random
import math

def is_prime(n):
    if n < 2:
        return False
    if n == 2:
        return True
    if n % 2 == 0:
        return False
    for i in range(3, int(math.sqrt(n)) + 1, 2):
        if n % i == 0:
            return False
    return True

def egcd(a, b):
    if a == 0:
        return (b, 0, 1)
    g, x1, y1 = egcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return (g, x, y)

def modinv(a, m):
    g, x, _ = egcd(a, m)
    if g != 1:
        raise Exception('Modular inverse does not exist')
    return x % m

def generate_prime_number(bits):
    """Generate a prime number with exactly 'bits' bits."""
    min_val = 1 << (bits - 1)
    max_val = (1 << bits) - 1
    attempts = 0
    while attempts < 100:
        candidate = random.randint(min_val, max_val)
        if candidate % 2 == 0:
            candidate += 1
        if candidate > max_val:
            candidate = max_val if max_val % 2 != 0 else max_val - 1
        if is_prime(candidate):
            return candidate
        attempts += 1
    # Fallback
    fallback_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
    valid_primes = [p for p in fallback_primes if p.bit_length() == bits]
    if valid_primes:
        return random.choice(valid_primes)
    return random.choice(fallback_primes)


def generate_rsa_keys(key_size):
    if key_size < 4:
        raise ValueError("Key size too small (min 4 bits).")
    if key_size > 16:
        raise ValueError("Key size too large (max 16 bits).")

    if key_size == 4:
        p, q = 3, 5
        n = p*q
    else:
        max_attempts = 1000  # Prevent infinite loop
        attempts = 0

        while attempts < max_attempts:
            p_bits = (key_size + 1) // 2
            q_bits = key_size // 2

            p = generate_prime_number(p_bits)
            q = generate_prime_number(q_bits)
            while q == p:
                q = generate_prime_number(q_bits)

            n = p * q
            if n.bit_length() == key_size:
                break  # Ensure n has exactly the requested bit length

            attempts += 1
        else:
            raise ValueError(f"Could not generate RSA keys with exactly {key_size} bits after {max_attempts} attempts.")

    phi = (p - 1) * (q - 1)

    possible_es = [i for i in range(3, min(phi, 1 << 8)) if math.gcd(i, phi) == 1]
    if not possible_es:
        raise ValueError("Could not find suitable public exponent e.")
    e = random.choice(possible_es)

    d = modinv(e, phi)
    return (e, n), (d, n)


def rsa_encrypt(plaintext, public_key):
    e, n = public_key
    ciphertext_chunks = []
    for ch in plaintext:
        chunk_int = ord(ch)
        if chunk_int >= n:
            raise ValueError(f"Character {ch} ({chunk_int}) too large for n={n}")
        cipher_int = pow(chunk_int, e, n)
        ciphertext_chunks.append(cipher_int)
    return ciphertext_chunks

def rsa_decrypt(ciphertext_chunks, private_key):
    d, n = private_key
    plaintext = ''
    for cipher_int in ciphertext_chunks:
        plain_int = pow(cipher_int, d, n)
        plaintext += chr(plain_int)
    return plaintext
