"""Tests for the toy RSA in Algorithms/rsa_module.py.

This module produces deliberately tiny keys (4 to 16-bit moduli) that serve
as targets for the factoring demonstrations.  Messages are encrypted one
character at a time, so it offers no security whatsoever.
"""
import math

import pytest

from Algorithms import rsa_module
from Algorithms.rsa_module import generate_rsa_keys, rsa_decrypt, rsa_encrypt

KEY_SIZES = list(range(4, 17))


def factor_semiprime(n):
    """Return (p, q) with p <= q and p * q == n, by trial division."""
    for p in range(2, math.isqrt(n) + 1):
        if n % p == 0:
            return p, n // p
    raise AssertionError(f"{n} has no non-trivial factor")


def primes_below(limit):
    sieve = bytearray([1]) * limit
    sieve[0:2] = b"\x00\x00"
    for i in range(2, math.isqrt(limit) + 1):
        if sieve[i]:
            sieve[i * i::i] = bytearray(len(sieve[i * i::i]))
    return {i for i in range(limit) if sieve[i]}


# ---------------------------------------------------------------- number theory helpers

def test_is_prime_agrees_with_a_sieve():
    primes = primes_below(5000)
    for n in range(-5, 5000):
        assert rsa_module.is_prime(n) == (n in primes), n


def test_egcd_returns_gcd_and_bezout_coefficients():
    for a in range(0, 40):
        for b in range(0, 40):
            g, x, y = rsa_module.egcd(a, b)
            assert g == math.gcd(a, b)
            assert a * x + b * y == g


def test_modinv_is_a_modular_inverse():
    for m in (7, 8, 15, 97, 3120, 65521):
        for a in range(1, min(m, 200)):
            if math.gcd(a, m) == 1:
                inverse = rsa_module.modinv(a, m)
                assert 0 <= inverse < m
                assert a * inverse % m == 1


def test_modinv_fails_when_no_inverse_exists():
    with pytest.raises(Exception, match="Modular inverse does not exist"):
        rsa_module.modinv(6, 15)


@pytest.mark.parametrize("bits", range(2, 9))
def test_generate_prime_number_has_the_requested_bit_length(bits):
    for _ in range(50):
        p = rsa_module.generate_prime_number(bits)
        assert rsa_module.is_prime(p)
        assert p.bit_length() == bits


# ---------------------------------------------------------------- key generation

@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_generated_keys_are_valid_rsa_keys(key_size):
    for _ in range(25):
        (e, n), (d, n_private) = generate_rsa_keys(key_size)
        assert n_private == n
        assert n.bit_length() == key_size

        p, q = factor_semiprime(n)
        assert p != q
        assert rsa_module.is_prime(p) and rsa_module.is_prime(q)

        phi = (p - 1) * (q - 1)
        assert 3 <= e < min(phi, 256)
        assert math.gcd(e, phi) == 1
        assert 0 < d < phi
        assert e * d % phi == 1


def test_smallest_key_sizes_always_give_the_same_modulus():
    # Quirk: there is only one way to build such small moduli from two
    # distinct odd primes of the required bit lengths.
    for _ in range(20):
        assert generate_rsa_keys(4)[0][1] == 15     # 3 * 5, hard-coded
        assert generate_rsa_keys(5)[0][1] == 21     # 7 * 3
        assert generate_rsa_keys(6)[0][1] == 35     # 5 * 7
        assert generate_rsa_keys(8)[0][1] == 143    # 11 * 13


def test_four_bit_key_has_identical_public_and_private_exponents():
    # Quirk: phi(15) = 8 and every odd e satisfies e * e = 1 (mod 8), so d == e.
    for _ in range(20):
        (e, n), (d, _) = generate_rsa_keys(4)
        assert n == 15 and e in (3, 5, 7) and d == e


@pytest.mark.parametrize("key_size, message", [
    (3, "too small"), (0, "too small"), (-8, "too small"),
    (17, "too large"), (2048, "too large"),
])
def test_key_size_limits(key_size, message):
    with pytest.raises(ValueError, match=message):
        generate_rsa_keys(key_size)


# ---------------------------------------------------------------- encryption

@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_every_value_below_the_modulus_round_trips(key_size):
    public_key, private_key = generate_rsa_keys(key_size)
    n = public_key[1]
    message = "".join(chr(m) for m in range(n))
    ciphertext = rsa_encrypt(message, public_key)
    assert rsa_decrypt(ciphertext, private_key) == message


@pytest.mark.parametrize("message", ["Hello, RSA!", "مرحبا", ""])
def test_text_round_trip_with_a_16_bit_key(message):
    public_key, private_key = generate_rsa_keys(16)
    ciphertext = rsa_encrypt(message, public_key)
    assert len(ciphertext) == len(message)
    assert rsa_decrypt(ciphertext, private_key) == message


def test_ciphertext_is_one_textbook_rsa_integer_per_character():
    # Known limitation: no padding and no chaining, so equal characters give
    # equal ciphertext values (a substitution cipher).
    e, n = public_key = generate_rsa_keys(16)[0]
    message = "abba"
    ciphertext = rsa_encrypt(message, public_key)
    assert ciphertext == [pow(ord(ch), e, n) for ch in message]
    assert ciphertext[0] == ciphertext[3] and ciphertext[1] == ciphertext[2]
    assert all(isinstance(c, int) and 0 <= c < n for c in ciphertext)


def test_wikipedia_worked_example():
    # n = 61 * 53 = 3233, e = 17, d = 2753: the character with code 65 encrypts to 2790.
    assert rsa_encrypt("A", (17, 3233)) == [2790]
    assert rsa_decrypt([2790], (2753, 3233)) == "A"


def test_characters_not_below_the_modulus_are_rejected():
    public_key = generate_rsa_keys(4)[0]     # n = 15
    assert rsa_encrypt("\x0e", public_key)   # code 14 is the largest that fits
    with pytest.raises(ValueError, match=r"Character A \(65\) too large for n=15"):
        rsa_encrypt("A", public_key)
    with pytest.raises(ValueError, match="too large"):
        rsa_encrypt("\x0f", public_key)      # code 15 == n


def test_seven_bit_keys_cannot_encrypt_all_ascii_letters():
    # A 7-bit modulus is at most 127, so part of the ASCII range is out of reach.
    public_key = generate_rsa_keys(7)[0]
    assert public_key[1] in (65, 77, 91)
    with pytest.raises(ValueError, match="too large"):
        rsa_encrypt("z", public_key)
