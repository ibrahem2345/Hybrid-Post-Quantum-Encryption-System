"""Tests for the textbook RSA helpers in Algorithms/rsa_function.py.

The hybrid file pipeline uses these functions to sign a SHA-256 digest and
to wrap the 16-byte AES key.  They are plain modular exponentiation without
OAEP or PSS padding; the last tests document what that implies.
"""
import hashlib

import pytest

from Algorithms.rsa_function import rsa_decrypt, rsa_encrypt, rsa_sign, rsa_verify

DIGEST = hashlib.sha256(b"message to be signed").digest()


def flip_bit(data, index, bit=0):
    changed = bytearray(data)
    changed[index] ^= 1 << bit
    return bytes(changed)


# ---------------------------------------------------------------- known answer

def test_wikipedia_worked_example():
    # n = 61 * 53 = 3233, e = 17, d = 2753: 65 encrypts to 2790 (0x0ae6).
    assert rsa_encrypt(b"A", 17, 3233) == bytes.fromhex("0ae6")
    assert rsa_decrypt(bytes.fromhex("0ae6"), 2753, 3233, expected_length=1) == b"A"
    # Signing is the private-key operation, so "signing" 2790 gives back 65.
    assert rsa_sign(bytes.fromhex("0ae6"), 2753, 3233) == b"\x00A"
    assert rsa_verify(b"\x00A", bytes.fromhex("0ae6"), 17, 3233) is True
    assert rsa_verify(b"\x00B", bytes.fromhex("0ae6"), 17, 3233) is False


# ---------------------------------------------------------------- signatures

def test_sign_then_verify(rsa_keys):
    key = rsa_keys.sender
    signature = rsa_sign(DIGEST, key.d, key.n)
    assert isinstance(signature, bytes)
    assert len(signature) == 256                      # always the modulus length
    assert rsa_verify(signature, DIGEST, key.e, key.n) is True
    # The signature is the digest, read as an integer, raised to d modulo n.
    assert pow(int.from_bytes(signature, "big"), key.e, key.n) == int.from_bytes(DIGEST, "big")


@pytest.mark.parametrize("index, bit", [(0, 0), (0, 7), (15, 3), (31, 0), (31, 7)])
def test_verify_rejects_a_modified_digest(rsa_keys, index, bit):
    key = rsa_keys.sender
    signature = rsa_sign(DIGEST, key.d, key.n)
    assert rsa_verify(signature, flip_bit(DIGEST, index, bit), key.e, key.n) is False


@pytest.mark.parametrize("index, bit", [(0, 0), (1, 5), (128, 2), (255, 0), (255, 7)])
def test_verify_rejects_a_modified_signature(rsa_keys, index, bit):
    key = rsa_keys.sender
    signature = rsa_sign(DIGEST, key.d, key.n)
    assert rsa_verify(flip_bit(signature, index, bit), DIGEST, key.e, key.n) is False


def test_verify_rejects_a_signature_made_with_another_key(rsa_keys):
    signature = rsa_sign(DIGEST, rsa_keys.outsider.d, rsa_keys.outsider.n)
    assert rsa_verify(signature, DIGEST, rsa_keys.sender.e, rsa_keys.sender.n) is False


def test_verify_rejects_a_digest_of_a_different_message(rsa_keys):
    key = rsa_keys.sender
    signature = rsa_sign(DIGEST, key.d, key.n)
    other = hashlib.sha256(b"another message").digest()
    assert rsa_verify(signature, other, key.e, key.n) is False


# ---------------------------------------------------------------- AES key wrapping

@pytest.mark.parametrize("aes_key", [
    bytes.fromhex("000102030405060708090a0b0c0d0e0f"),   # one leading zero byte
    bytes.fromhex("00000000aabbccddeeff001122334455"),   # four leading zero bytes
    bytes(15) + b"\x01",                                 # fifteen leading zero bytes
    bytes(16),                                           # all zero
    b"\xff" * 16,
    bytes.fromhex("8f1d2c3b4a5968778695a4b3c2d1e0ff"),
])
def test_wrap_and_unwrap_a_16_byte_key(rsa_keys, aes_key):
    key = rsa_keys.receiver
    wrapped = rsa_encrypt(aes_key, key.e, key.n)
    assert len(wrapped) == 256
    assert rsa_decrypt(wrapped, key.d, key.n) == aes_key


def test_unwrap_with_the_wrong_private_key_gives_a_different_key(rsa_keys):
    aes_key = bytes.fromhex("8f1d2c3b4a5968778695a4b3c2d1e0ff")
    wrapped = rsa_encrypt(aes_key, rsa_keys.receiver.e, rsa_keys.receiver.n)
    unwrapped = rsa_decrypt(wrapped, rsa_keys.outsider.d, rsa_keys.outsider.n)
    assert len(unwrapped) == 16
    assert unwrapped != aes_key


def test_expected_length_controls_the_size_of_the_result(rsa_keys):
    key = rsa_keys.receiver
    # A 32-byte secret needs expected_length=32 ...
    secret = bytes(range(1, 33))
    wrapped = rsa_encrypt(secret, key.e, key.n)
    assert rsa_decrypt(wrapped, key.d, key.n, expected_length=32) == secret
    # ... because the default keeps only the last 16 bytes.
    assert rsa_decrypt(wrapped, key.d, key.n) == secret[-16:]
    # Without an expected length, leading zero bytes are lost.
    wrapped = rsa_encrypt(b"\x00\x00\x07\x08", key.e, key.n)
    assert rsa_decrypt(wrapped, key.d, key.n, expected_length=None) == b"\x07\x08"
    assert rsa_decrypt(wrapped, key.d, key.n, expected_length=4) == b"\x00\x00\x07\x08"


# ---------------------------------------------------------------- known limitations

def test_known_limitation_encryption_is_deterministic(rsa_keys):
    """No random padding: equal plaintexts give equal ciphertexts."""
    key = rsa_keys.receiver
    aes_key = bytes(range(16))
    assert rsa_encrypt(aes_key, key.e, key.n) == rsa_encrypt(aes_key, key.e, key.n)


def test_known_limitation_textbook_rsa_is_multiplicatively_homomorphic(rsa_keys):
    """Without OAEP, Enc(a) * Enc(b) mod n is a valid encryption of a * b.

    This malleability is the reason real systems never use unpadded RSA.
    """
    key = rsa_keys.receiver
    a, b = 0x1234567890ABCDEF, 0x0FEDCBA987654321
    enc_a = int.from_bytes(rsa_encrypt(a.to_bytes(16, "big"), key.e, key.n), "big")
    enc_b = int.from_bytes(rsa_encrypt(b.to_bytes(16, "big"), key.e, key.n), "big")
    product = (enc_a * enc_b % key.n).to_bytes(256, "big")
    assert rsa_decrypt(product, key.d, key.n) == (a * b).to_bytes(16, "big")


def test_known_limitation_signatures_can_be_combined_without_the_private_key(rsa_keys):
    """Without PSS, Sign(a) * Sign(b) mod n verifies as a signature of a * b."""
    key = rsa_keys.sender
    a, b = (3).to_bytes(32, "big"), (5).to_bytes(32, "big")
    sig_a = int.from_bytes(rsa_sign(a, key.d, key.n), "big")
    sig_b = int.from_bytes(rsa_sign(b, key.d, key.n), "big")
    forged = (sig_a * sig_b % key.n).to_bytes(256, "big")
    assert rsa_verify(forged, (15).to_bytes(32, "big"), key.e, key.n) is True
