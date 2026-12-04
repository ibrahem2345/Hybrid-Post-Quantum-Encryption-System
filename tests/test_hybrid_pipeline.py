"""End-to-end tests for the "AES CBC HYBRID" file pipeline.

Algorithms/AES_Hybrid_enc.py signs the SHA-256 digest of a file with the
sender's RSA private key, encrypts ``length || signature || plaintext`` with
AES-128-CBC and wraps the AES key with the receiver's RSA public key.
Algorithms/AES_Hybrid_dec.py reverses the steps and verifies the signature.
The RSA operations are textbook RSA (see test_rsa_textbook.py).
"""
import base64
import hashlib
import os
import random

import pytest
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from Algorithms.AES_Hybrid_dec import decrypt_hybrid_file
from Algorithms.AES_Hybrid_enc import hybrid_encrypt_file

AES_KEY_HEX = "8f1d2c3b4a5968778695a4b3c2d1e0ff"
IV_HEX = "000102030405060708090a0b0c0d0e0f"
SIGNATURE_FAILED = "Signature verification failed"


def encrypt(work_dir, rsa_keys, name, data, key_hex=AES_KEY_HEX, iv_hex=IV_HEX):
    """Encrypt data from sender to receiver; return (summary, path of the .enc file)."""
    source = work_dir / name
    source.write_bytes(data)
    summary = hybrid_encrypt_file(rsa_keys.receiver.public_path, rsa_keys.sender.private_path,
                                  str(source), key_hex, iv_hex)
    stem = os.path.splitext(name)[0]
    return summary, work_dir / "Encrypted Files" / stem / f"{name}.enc"


def decrypt(rsa_keys, enc_path):
    return decrypt_hybrid_file(rsa_keys.receiver.private_path, rsa_keys.sender.public_path,
                               str(enc_path))


def modify_base64_file(path, index):
    """Flip one bit of the binary content of a Base64-encoded file."""
    raw = bytearray(base64.b64decode(path.read_bytes()))
    raw[index] ^= 0x01
    path.write_bytes(base64.b64encode(bytes(raw)))


# ---------------------------------------------------------------- round trips

@pytest.mark.parametrize("size", [0, 1, 15, 16, 1000])
def test_round_trip(work_dir, rsa_keys, size):
    data = random.Random(size).randbytes(size)
    _, enc_path = encrypt(work_dir, rsa_keys, "document.bin", data)
    decrypt(rsa_keys, enc_path)
    assert (work_dir / "Decrypted Files" / "document.bin").read_bytes() == data


def test_round_trip_with_an_aes_key_that_starts_with_zero_bytes(work_dir, rsa_keys):
    # Textbook RSA drops leading zero bytes; the unwrapping step restores them.
    data = b"leading zeros in the key must survive the RSA wrapping"
    _, enc_path = encrypt(work_dir, rsa_keys, "notes.txt", data,
                          key_hex="0000000000a1b2c3d4e5f60718293a4b")
    decrypt(rsa_keys, enc_path)
    assert (work_dir / "Decrypted Files" / "notes.txt").read_bytes() == data


def test_output_files_and_summaries(work_dir, rsa_keys):
    data = b"The quick brown fox jumps over the lazy dog"
    digest = hashlib.sha256(data).hexdigest()

    summary, enc_path = encrypt(work_dir, rsa_keys, "report.final.txt", data)
    folder = work_dir / "Encrypted Files" / "report.final"
    assert sorted(p.name for p in folder.iterdir()) == [
        "report.final.txt.enc", "report.final.txt.iv", "report.final.txt.key.enc"]
    assert enc_path.is_file()
    assert digest in summary
    # Quirk: the summary shown to the user also contains the AES key.
    assert AES_KEY_HEX in summary

    summary = decrypt(rsa_keys, enc_path)
    assert digest in summary
    assert AES_KEY_HEX in summary
    assert (work_dir / "Decrypted Files" / "report.final.txt").read_bytes() == data


def test_container_format_can_be_opened_independently(work_dir, rsa_keys):
    """Check every part of the output with independent code (hashlib, pow, library AES)."""
    data = random.Random(7).randbytes(300)
    _, enc_path = encrypt(work_dir, rsa_keys, "payload.bin", data)
    folder = enc_path.parent
    aes_key, iv = bytes.fromhex(AES_KEY_HEX), bytes.fromhex(IV_HEX)

    # .iv: the IV in Base64, stored in the clear.
    assert base64.b64decode((folder / "payload.bin.iv").read_bytes(), validate=True) == iv

    # .key.enc: the AES key as an integer raised to e modulo the receiver's n.
    wrapped = base64.b64decode((folder / "payload.bin.key.enc").read_bytes(), validate=True)
    assert len(wrapped) == 256
    receiver = rsa_keys.receiver
    assert int.from_bytes(wrapped, "big") == pow(int.from_bytes(aes_key, "big"), receiver.e, receiver.n)

    # .enc: AES-128-CBC with PKCS#7 padding over length || signature || plaintext.
    ciphertext = base64.b64decode(enc_path.read_bytes(), validate=True)
    decryptor = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    combined = unpadder.update(decryptor.update(ciphertext) + decryptor.finalize()) + unpadder.finalize()
    assert int.from_bytes(combined[:4], "big") == 256
    signature, plaintext = combined[4:260], combined[260:]
    assert plaintext == data

    # The signature is the SHA-256 digest raised to the sender's d (sign-then-encrypt).
    sender = rsa_keys.sender
    recovered = pow(int.from_bytes(signature, "big"), sender.e, sender.n)
    assert recovered == int.from_bytes(hashlib.sha256(data).digest(), "big")


# ---------------------------------------------------------------- rejection

def test_wrong_sender_public_key_is_rejected(work_dir, rsa_keys):
    _, enc_path = encrypt(work_dir, rsa_keys, "document.bin", b"signed by the sender")
    with pytest.raises(ValueError, match=SIGNATURE_FAILED):
        decrypt_hybrid_file(rsa_keys.receiver.private_path, rsa_keys.outsider.public_path, str(enc_path))
    assert not (work_dir / "Decrypted Files" / "document.bin").exists()


def test_wrong_receiver_private_key_is_rejected(work_dir, rsa_keys):
    # The unwrapped AES key is wrong, so either the padding check or the
    # signature check fails; both raise ValueError.
    _, enc_path = encrypt(work_dir, rsa_keys, "document.bin", b"for the receiver only")
    with pytest.raises(ValueError):
        decrypt_hybrid_file(rsa_keys.outsider.private_path, rsa_keys.sender.public_path, str(enc_path))
    assert not (work_dir / "Decrypted Files" / "document.bin").exists()


@pytest.mark.parametrize("index, region", [
    (40, "signature"),      # inside the encrypted signature
    (600, "plaintext"),     # inside the encrypted file content
])
def test_tampered_ciphertext_fails_signature_verification(work_dir, rsa_keys, index, region):
    data = random.Random(11).randbytes(1000)
    _, enc_path = encrypt(work_dir, rsa_keys, "document.bin", data)
    modify_base64_file(enc_path, index)
    with pytest.raises(ValueError, match=SIGNATURE_FAILED):
        decrypt(rsa_keys, enc_path)
    assert not (work_dir / "Decrypted Files" / "document.bin").exists()


def test_tampered_last_block_is_rejected(work_dir, rsa_keys):
    # Changing the final block breaks the padding or, failing that, the signature.
    data = random.Random(12).randbytes(1000)
    _, enc_path = encrypt(work_dir, rsa_keys, "document.bin", data)
    modify_base64_file(enc_path, -1)
    with pytest.raises(ValueError):
        decrypt(rsa_keys, enc_path)
    assert not (work_dir / "Decrypted Files" / "document.bin").exists()


def test_tampered_iv_is_rejected(work_dir, rsa_keys):
    # The IV only influences the first block, which holds the start of the signature.
    _, enc_path = encrypt(work_dir, rsa_keys, "document.bin", b"integrity covers the IV as well")
    modify_base64_file(enc_path.parent / "document.bin.iv", 8)
    with pytest.raises(ValueError, match=SIGNATURE_FAILED):
        decrypt(rsa_keys, enc_path)


def test_tampered_wrapped_key_is_rejected(work_dir, rsa_keys):
    _, enc_path = encrypt(work_dir, rsa_keys, "document.bin", b"key transport is not malleable here")
    modify_base64_file(enc_path.parent / "document.bin.key.enc", 100)
    with pytest.raises(ValueError):
        decrypt(rsa_keys, enc_path)
    assert not (work_dir / "Decrypted Files" / "document.bin").exists()


# ---------------------------------------------------------------- argument validation

@pytest.mark.parametrize("key_hex, iv_hex", [
    (AES_KEY_HEX[:30], IV_HEX),          # 15 bytes
    (AES_KEY_HEX + "00", IV_HEX),        # 17 bytes
    (AES_KEY_HEX * 2, IV_HEX),           # a 256-bit key is not accepted
    (AES_KEY_HEX, IV_HEX[:30]),
    ("not hexadecimal at all, sorry!!!", IV_HEX),
    ("0123456789abcdef", IV_HEX),        # 16 text characters are only 8 bytes of hex
])
def test_key_and_iv_must_be_32_hex_characters(work_dir, rsa_keys, key_hex, iv_hex):
    source = work_dir / "document.bin"
    source.write_bytes(b"data")
    with pytest.raises(ValueError):
        hybrid_encrypt_file(rsa_keys.receiver.public_path, rsa_keys.sender.private_path,
                            str(source), key_hex, iv_hex)
    assert not (work_dir / "Encrypted Files").exists()
