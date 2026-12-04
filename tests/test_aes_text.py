"""Tests for the from-scratch AES-128-CBC text cipher.

Algorithms/AES.py encrypts and Algorithms/AESdec.py decrypts.  The block
cipher is checked against the FIPS-197 and NIST SP 800-38A test vectors and
against the 'cryptography' library; the text-level functions are checked for
the way they interpret keys, IVs and errors.
"""
import base64
import random

import pytest
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from Algorithms import AES, AESdec

KEY_TEXT = "0123456789abcdef"
IV_TEXT = "fedcba9876543210"

# (key, plaintext block, ciphertext block)
BLOCK_VECTORS = [
    pytest.param("000102030405060708090a0b0c0d0e0f",
                 "00112233445566778899aabbccddeeff",
                 "69c4e0d86a7b0430d8cdb78070b4c55a",
                 id="fips197-appendix-c1"),
    pytest.param("2b7e151628aed2a6abf7158809cf4f3c",
                 "3243f6a8885a308d313198a2e0370734",
                 "3925841d02dc09fbdc118597196a0b32",
                 id="fips197-appendix-b"),
    pytest.param("2b7e151628aed2a6abf7158809cf4f3c",
                 "6bc1bee22e409f96e93d7e117393172a",
                 "3ad77bb40d7a3660a89ecaf32466ef97",
                 id="sp800-38a-ecb-block1"),
]

# NIST SP 800-38A, F.2.1 CBC-AES128.Encrypt
CBC_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
CBC_IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
CBC_PLAINTEXT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
CBC_CIPHERTEXT = bytes.fromhex(
    "7649abac8119b246cee98e9b12e9197d"
    "5086cb9b507219ee95db113a917678b2"
    "73bed6b8e3c1743b7116e69e22229516"
    "3ff1caa1681fac09120eca307586e1a7"
)

# Message lengths around every block boundary up to five blocks.
LENGTHS = list(range(0, 50)) + [63, 64, 65, 79, 80, 81]


def reference_cbc_encrypt(data, key, iv):
    """AES-128-CBC with PKCS#7 padding from the 'cryptography' library."""
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def reference_ecb_encrypt(block, key):
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


# ---------------------------------------------------------------- building blocks

def test_sbox_and_inverse_sbox_are_inverse_permutations():
    assert sorted(AES.s_box) == list(range(256))
    assert AES.s_box == AESdec.s_box
    assert all(AESdec.inv_s_box[AES.s_box[x]] == x for x in range(256))


def test_gf256_multiplication_examples_from_fips197():
    # FIPS-197 section 4.2: {57} x {83} = {c1} and {57} x {13} = {fe}.
    assert AES.gmul(0x57, 0x83) == 0xC1
    assert AES.gmul(0x57, 0x13) == 0xFE
    assert AESdec.gmul(0x57, 0x83) == 0xC1


@pytest.mark.parametrize("column, mixed", [
    ([0xDB, 0x13, 0x53, 0x45], [0x8E, 0x4D, 0xA1, 0xBC]),
    ([0xF2, 0x0A, 0x22, 0x5C], [0x9F, 0xDC, 0x58, 0x9D]),
])
def test_mix_columns_known_columns(column, mixed):
    assert AES.mix_single_column(column) == mixed
    assert AESdec.inv_mix_single_column(mixed) == column


def test_key_expansion_matches_fips197_appendix_a1():
    key = list(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))
    for module in (AES, AESdec):
        words = module.key_expansion(key)
        assert len(words) == 44
        assert bytes(words[4]).hex() == "a0fafe17"
        assert bytes(words[43]).hex() == "b6630ca6"
        round_keys = module.format_round_keys(words)
        assert len(round_keys) == 11
        assert bytes(round_keys[10]).hex() == "d014f9a8c9ee2589e13f0cc8b6630ca6"


def test_key_expansion_rejects_keys_that_are_not_16_bytes():
    with pytest.raises(ValueError):
        AES.key_expansion(list(range(24)))
    with pytest.raises(ValueError):
        AESdec.key_expansion(list(range(15)))


# ---------------------------------------------------------------- block cipher

@pytest.mark.parametrize("key, plaintext, ciphertext", BLOCK_VECTORS)
def test_encrypt_block_known_answers(key, plaintext, ciphertext):
    result = AES.aes_encrypt_block(list(bytes.fromhex(plaintext)), list(bytes.fromhex(key)))
    assert bytes(result).hex() == ciphertext


@pytest.mark.parametrize("key, plaintext, ciphertext", BLOCK_VECTORS)
def test_decrypt_block_known_answers(key, plaintext, ciphertext):
    result = AESdec.aes_decrypt_block(list(bytes.fromhex(ciphertext)), list(bytes.fromhex(key)))
    assert bytes(result).hex() == plaintext


def test_block_cipher_matches_library_on_random_blocks():
    rng = random.Random(197)
    for _ in range(40):
        key, block = rng.randbytes(16), rng.randbytes(16)
        expected = reference_ecb_encrypt(block, key)
        assert bytes(AES.aes_encrypt_block(list(block), list(key))) == expected
        assert bytes(AESdec.aes_decrypt_block(list(expected), list(key))) == block


# ---------------------------------------------------------------- CBC mode and padding

def test_cbc_encrypt_matches_sp800_38a_vectors():
    # aes_encrypt1 is raw CBC: it does not pad, so the NIST vectors apply directly.
    assert AES.aes_encrypt1(CBC_PLAINTEXT, CBC_KEY, CBC_IV) == CBC_CIPHERTEXT


def test_cbc_decrypt_matches_sp800_38a_vectors():
    # aes_decrypt_cbc always strips PKCS#7 padding, so the NIST ciphertext is
    # extended by the padding block that the reference library produces.
    ciphertext = reference_cbc_encrypt(CBC_PLAINTEXT, CBC_KEY, CBC_IV)
    assert ciphertext[:64] == CBC_CIPHERTEXT and len(ciphertext) == 80
    assert AESdec.aes_decrypt_cbc(ciphertext, CBC_KEY, CBC_IV) == CBC_PLAINTEXT


def test_cbc_with_pkcs7_matches_library_for_many_lengths():
    rng = random.Random(3801)
    for length in LENGTHS:
        key, iv, data = rng.randbytes(16), rng.randbytes(16), rng.randbytes(length)
        expected = reference_cbc_encrypt(data, key, iv)
        assert AES.aes_encrypt1(AES.pkcs7_pad(data), key, iv) == expected, length


def test_cbc_decrypt_inverts_library_encryption_for_many_lengths():
    rng = random.Random(3802)
    for length in LENGTHS:
        key, iv, data = rng.randbytes(16), rng.randbytes(16), rng.randbytes(length)
        ciphertext = reference_cbc_encrypt(data, key, iv)
        assert AESdec.aes_decrypt_cbc(ciphertext, key, iv) == data, length


@pytest.mark.parametrize("length, pad_length", [(0, 16), (1, 15), (15, 1), (16, 16), (17, 15), (32, 16)])
def test_pkcs7_pad_always_adds_between_1_and_16_bytes(length, pad_length):
    data = bytes(range(length))
    padded = AES.pkcs7_pad(data)
    assert padded == data + bytes([pad_length]) * pad_length
    assert len(padded) % 16 == 0
    assert AESdec.pkcs7_unpad(padded) == data


@pytest.mark.parametrize("padded", [
    bytes(15) + b"\x00",            # padding length 0
    bytes(15) + b"\x11",            # padding length 17
    bytes(13) + b"\x02\x03\x03",    # padding bytes disagree
])
def test_pkcs7_unpad_rejects_malformed_padding(padded):
    with pytest.raises(ValueError, match="Invalid padding"):
        AESdec.pkcs7_unpad(padded)


@pytest.mark.parametrize("key_length, iv_length", [(15, 16), (17, 16), (32, 16), (16, 15), (16, 17)])
def test_cbc_functions_reject_wrong_key_or_iv_length(key_length, iv_length):
    with pytest.raises(ValueError):
        AES.aes_encrypt1(bytes(16), bytes(key_length), bytes(iv_length))
    with pytest.raises(ValueError):
        AESdec.aes_decrypt_cbc(bytes(16), bytes(key_length), bytes(iv_length))


# ---------------------------------------------------------------- Base64 helpers

def test_base64_encode_matches_standard_library():
    rng = random.Random(64)
    for length in range(0, 40):
        data = rng.randbytes(length)
        assert AES.base64_encode(data) == base64.b64encode(data).decode("ascii")


def test_base64_decode_matches_standard_library():
    rng = random.Random(46)
    for length in range(0, 40):
        data = rng.randbytes(length)
        assert AESdec.base64_decode(base64.b64encode(data).decode("ascii")) == data


# ---------------------------------------------------------------- text interface

@pytest.mark.parametrize("plaintext", [
    "",
    "a",
    "fifteen chars!!",
    "sixteen chars!!!",
    "seventeen chars!!",
    "A longer message that spans several AES blocks, to exercise the chaining.",
    "مرحبا بالعالم",
    "line one\nline two\ttabbed",
])
def test_text_round_trip(plaintext):
    ciphertext = AES.aes_encrypt(plaintext, KEY_TEXT, IV_TEXT)
    assert AESdec.aes_decrypt(ciphertext, KEY_TEXT, IV_TEXT) == plaintext


def test_text_key_and_iv_are_used_as_utf8_bytes_not_hex():
    # The 16 characters typed by the user are the key itself; the result is
    # the Base64 form of standard AES-128-CBC with PKCS#7 padding.
    plaintext = "attack at dawn"
    expected = reference_cbc_encrypt(plaintext.encode("utf-8"),
                                     KEY_TEXT.encode("utf-8"), IV_TEXT.encode("utf-8"))
    result = AES.aes_encrypt(plaintext, KEY_TEXT, IV_TEXT)
    assert isinstance(result, str)
    assert base64.b64decode(result, validate=True) == expected


def test_text_decrypt_reads_ciphertext_produced_by_the_library():
    plaintext = "interoperability check"
    ciphertext = reference_cbc_encrypt(plaintext.encode("utf-8"),
                                       KEY_TEXT.encode("utf-8"), IV_TEXT.encode("utf-8"))
    encoded = base64.b64encode(ciphertext).decode("ascii")
    assert AESdec.aes_decrypt(encoded, KEY_TEXT, IV_TEXT) == plaintext
    # Surrounding whitespace (for example a pasted trailing newline) is ignored.
    assert AESdec.aes_decrypt("  " + encoded + "\n", KEY_TEXT, IV_TEXT) == plaintext


@pytest.mark.parametrize("key, iv", [
    ("short", IV_TEXT),
    (KEY_TEXT + "x", IV_TEXT),
    (KEY_TEXT, "short"),
    (KEY_TEXT, IV_TEXT + "x"),
])
def test_text_encrypt_requires_exactly_16_characters(key, iv):
    # The length check is an assert statement on the number of characters.
    with pytest.raises(AssertionError):
        AES.aes_encrypt("message", key, iv)


def test_text_encrypt_truncates_non_ascii_key_and_iv_to_16_utf8_bytes():
    # Quirk: the length check counts characters, the cipher uses UTF-8 bytes.
    # Sixteen Greek letters are 32 bytes, of which only the first 16 are used.
    key = "αβγδεζηθικλμνξοπ"
    iv = "ρστυφχψωαβγδεζηθ"
    assert len(key) == len(iv) == 16
    assert len(key.encode("utf-8")) == len(iv.encode("utf-8")) == 32

    ciphertext = AES.aes_encrypt("message", key, iv)
    expected = reference_cbc_encrypt(b"message", key.encode("utf-8")[:16], iv.encode("utf-8")[:16])
    assert base64.b64decode(ciphertext) == expected
    # Only the first eight letters matter, on both sides.
    assert AESdec.aes_decrypt(ciphertext, key[:8], iv[:8]) == "message"
    assert AESdec.aes_decrypt(ciphertext, key, iv) == "message"


def test_text_decrypt_pads_short_keys_with_zero_bytes_and_truncates_long_ones():
    # Quirk: unlike aes_encrypt, aes_decrypt does not check the key length.
    iv = IV_TEXT.encode("utf-8")
    short = base64.b64encode(reference_cbc_encrypt(b"message", b"abc" + bytes(13), iv)).decode("ascii")
    assert AESdec.aes_decrypt(short, "abc", IV_TEXT) == "message"
    long = base64.b64encode(reference_cbc_encrypt(b"message", KEY_TEXT.encode("utf-8"), iv)).decode("ascii")
    assert AESdec.aes_decrypt(long, KEY_TEXT + "ignored tail", IV_TEXT) == "message"


def test_text_decrypt_returns_the_error_instead_of_raising():
    # Quirk: a failed decryption (here: wrong key, so the padding is invalid)
    # is reported by returning the exception object, not by raising it.
    ciphertext = AES.aes_encrypt("hello", KEY_TEXT, IV_TEXT)
    result = AESdec.aes_decrypt(ciphertext, "0123456789abcdeX", IV_TEXT)
    assert isinstance(result, ValueError)
    assert "Invalid padding" in str(result)


def test_text_decrypt_with_wrong_iv_changes_only_the_affected_bytes_of_the_first_block():
    plaintext = "0123456789ABCDEF" + "second block stays intact"
    ciphertext = AES.aes_encrypt(plaintext, KEY_TEXT, IV_TEXT)
    other_iv = "Xedcba9876543210"   # differs from IV_TEXT in the first byte only
    result = AESdec.aes_decrypt(ciphertext, KEY_TEXT, other_iv)
    assert result != plaintext
    assert result[1:] == plaintext[1:]
    assert ord(result[0]) == ord(plaintext[0]) ^ ord("f") ^ ord("X")
