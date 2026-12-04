"""Tests for the from-scratch AES-CBC file cipher.

Algorithms/AES_file.py encrypts a file to Base64 text and
Algorithms/AESdec_file.py restores it.  The two modules are self-consistent,
and these tests pin down their file handling.  Two defects are recorded as
strict expected failures (see the tests marked ``xfail``):

* the block cipher applies the round keys transposed, so its output is not
  AES-128 and cannot be read by a standard AES implementation;
* the Base64 decoder mishandles input without ``=`` padding, so one third of
  all file sizes cannot be decrypted.
"""
import base64
import os
import random

import pytest
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from Algorithms import AES_file, AESdec_file

KEY = "0123456789abcdef"
IV = "fedcba9876543210"

FIPS197_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
FIPS197_PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")
FIPS197_CIPHERTEXT = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

# The ciphertext of an n-byte file has 16 * (n // 16 + 1) bytes.  Its Base64
# form carries no "=" padding exactly when that is a multiple of 3, i.e. when
# n % 48 is in 32..47.  Those sizes hit the decoder defect and are kept apart.
SIZES_THAT_WORK = [0, 1, 15, 16, 17, 31, 48, 100, 4096]
SIZES_HIT_BY_BASE64_DEFECT = [32, 47, 80, 1000]


def write_input(directory, name, data):
    path = directory / name
    path.write_bytes(data)
    return str(path)


def encrypt_then_decrypt(work_dir, name, data, key=KEY, iv=IV):
    """Run both modules on data and return the restored bytes."""
    encrypted_path = AES_file.process_and_save(write_input(work_dir, name, data), key, iv)
    decrypted_path = AESdec_file.process_and_restore(encrypted_path, key, iv)
    with open(decrypted_path, "rb") as f:
        return f.read()


# ---------------------------------------------------------------- round trips

@pytest.mark.parametrize("size", SIZES_THAT_WORK)
def test_round_trip(work_dir, size):
    data = random.Random(size).randbytes(size)
    assert encrypt_then_decrypt(work_dir, "data.bin", data) == data


def test_round_trip_of_every_byte_value(work_dir):
    data = bytes(range(256))
    assert encrypt_then_decrypt(work_dir, "all_bytes.bin", data) == data


def test_output_locations_and_names(work_dir):
    source = write_input(work_dir, "report.pdf", b"not really a pdf")

    encrypted_path = AES_file.process_and_save(source, KEY, IV)
    assert encrypted_path == os.path.join("Encrypted Files", "report.pdf.enc")
    assert (work_dir / "Encrypted Files" / "report.pdf.enc").is_file()

    decrypted_path = AESdec_file.process_and_restore(encrypted_path, KEY, IV)
    assert decrypted_path == os.path.join("Decrypted Files", "report.pdf")
    assert (work_dir / "Decrypted Files" / "report.pdf").read_bytes() == b"not really a pdf"
    # The source file is left untouched.
    assert (work_dir / "report.pdf").read_bytes() == b"not really a pdf"


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 100])
def test_encrypted_file_is_base64_text_of_whole_blocks(work_dir, size):
    encrypted_path = AES_file.process_and_save(write_input(work_dir, "data.bin", bytes(size)), KEY, IV)
    with open(encrypted_path, "r", encoding="ascii") as f:
        ciphertext = base64.b64decode(f.read(), validate=True)
    # PKCS#7 always adds a block's worth of padding or less, never zero bytes.
    assert len(ciphertext) == 16 * (size // 16 + 1)


def test_key_and_iv_may_be_given_as_paths_to_text_files(work_dir):
    source = write_input(work_dir, "data.bin", b"key material read from files")
    key_file = work_dir / "aes.key"
    iv_file = work_dir / "aes.iv"
    key_file.write_text(KEY + "\n")       # surrounding whitespace is stripped
    iv_file.write_text("  " + IV + "\n")

    from_files = AES_file.process_and_save(source, str(key_file), str(iv_file))
    with open(from_files) as f:
        ciphertext_from_files = f.read()
    from_text = AES_file.process_and_save(source, KEY, IV)
    with open(from_text) as f:
        assert f.read() == ciphertext_from_files

    restored = AESdec_file.process_and_restore(from_files, str(key_file), str(iv_file))
    with open(restored, "rb") as f:
        assert f.read() == b"key material read from files"


@pytest.mark.parametrize("key, iv", [
    ("short", IV),
    (KEY + "x", IV),
    (KEY, "short"),
    ("000102030405060708090a0b0c0d0e0f", IV),   # hex is not decoded: 32 characters are 32 bytes
    ("é" * 16, IV),                             # 16 characters but 32 UTF-8 bytes
])
def test_key_and_iv_must_be_16_bytes_of_text(work_dir, key, iv):
    source = write_input(work_dir, "data.bin", b"data")
    with pytest.raises(ValueError, match="16 bytes"):
        AES_file.process_and_save(source, key, iv)
    encrypted_path = AES_file.process_and_save(source, KEY, IV)
    with pytest.raises(ValueError, match="16 bytes"):
        AESdec_file.process_and_restore(encrypted_path, key, iv)


def test_wrong_key_does_not_recover_the_plaintext(work_dir):
    data = b"sixteen byte msg" * 4 + b"tail"
    encrypted_path = AES_file.process_and_save(write_input(work_dir, "data.bin", data), KEY, IV)
    try:
        restored_path = AESdec_file.process_and_restore(encrypted_path, "0123456789abcdeX", IV)
    except ValueError:
        return  # the usual outcome: the padding check fails
    with open(restored_path, "rb") as f:
        assert f.read() != data


def test_wrong_iv_corrupts_only_the_first_block(work_dir):
    data = random.Random(1).randbytes(100)
    encrypted_path = AES_file.process_and_save(write_input(work_dir, "data.bin", data), KEY, IV)
    restored_path = AESdec_file.process_and_restore(encrypted_path, KEY, "0000000000000000")
    with open(restored_path, "rb") as f:
        restored = f.read()
    assert restored[:16] != data[:16]
    assert restored[16:] == data[16:]


def test_known_limitation_ciphertext_is_not_authenticated(work_dir):
    """CBC without a MAC: a modified ciphertext decrypts without any error.

    Flipping one bit of ciphertext block 0 garbles plaintext block 0 and
    flips the same bit of plaintext block 1; later blocks are unchanged.
    """
    data = random.Random(2).randbytes(50)
    encrypted_path = AES_file.process_and_save(write_input(work_dir, "data.bin", data), KEY, IV)
    with open(encrypted_path, "r", encoding="ascii") as f:
        ciphertext = bytearray(base64.b64decode(f.read()))
    ciphertext[5] ^= 0x01
    with open(encrypted_path, "w", encoding="ascii") as f:
        f.write(base64.b64encode(bytes(ciphertext)).decode("ascii"))

    restored_path = AESdec_file.process_and_restore(encrypted_path, KEY, IV)
    with open(restored_path, "rb") as f:
        restored = f.read()
    assert len(restored) == len(data)
    assert restored[:16] != data[:16]
    expected_second_block = bytearray(data[16:32])
    expected_second_block[5] ^= 0x01
    assert restored[16:32] == bytes(expected_second_block)
    assert restored[32:] == data[32:]


# ---------------------------------------------------------------- Base64 helpers

def test_b64encode_matches_standard_library():
    rng = random.Random(64)
    for length in range(0, 40):
        data = rng.randbytes(length)
        assert AES_file.b64encode(data) == base64.b64encode(data).decode("ascii")


def test_b64decode_of_padded_input_matches_standard_library():
    rng = random.Random(46)
    for length in range(1, 60):
        if length % 3 == 0:
            continue  # unpadded Base64, see the expected failure below
        data = rng.randbytes(length)
        assert AESdec_file.b64decode(base64.b64encode(data).decode("ascii")) == data


# ---------------------------------------------------------------- recorded defects

@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="AESdec_file.b64decode appends three zero bytes when the input "
                          "length is a multiple of 4 and carries no '=' padding")
def test_b64decode_of_unpadded_input_matches_standard_library():
    data = bytes(range(48))
    assert AESdec_file.b64decode(base64.b64encode(data).decode("ascii")) == data


@pytest.mark.xfail(strict=True, raises=IndexError,
                   reason="files whose size modulo 48 is 32..47 cannot be decrypted: the "
                          "Base64 decoder defect leaves a partial 3-byte block that the "
                          "block cipher rejects with IndexError")
@pytest.mark.parametrize("size", SIZES_HIT_BY_BASE64_DEFECT)
def test_round_trip_when_base64_has_no_padding(work_dir, size):
    data = random.Random(size).randbytes(size)
    assert encrypt_then_decrypt(work_dir, "data.bin", data) == data


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="AES_file.add_round_key reads the round key as k[4*r + c] although "
                          "the state is laid out as state[r][c] = block[r + 4*c]; the round "
                          "keys are applied transposed, so the cipher is not AES-128")
def test_encrypt_block_matches_fips197_appendix_c1():
    assert AES_file.aes_encrypt_block(FIPS197_PLAINTEXT, FIPS197_KEY) == FIPS197_CIPHERTEXT


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="AESdec_file.add_round_key applies the round keys transposed in the "
                          "same way as AES_file, so it cannot decrypt real AES-128")
def test_decrypt_block_matches_fips197_appendix_c1():
    assert AESdec_file.aes_decrypt_block(FIPS197_CIPHERTEXT, FIPS197_KEY) == FIPS197_PLAINTEXT


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="consequence of the transposed round keys: encrypted files are not "
                          "standard AES-128-CBC and other tools cannot decrypt them")
def test_cbc_encryption_matches_cryptography_library():
    key, iv, data = KEY.encode("ascii"), IV.encode("ascii"), b"interoperability check"
    padder = padding.PKCS7(128).padder()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    expected = encryptor.update(padder.update(data) + padder.finalize()) + encryptor.finalize()
    assert AES_file.aes_cbc_encrypt(data, key, iv) == expected
