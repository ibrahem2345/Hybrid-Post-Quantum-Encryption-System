"""End-to-end tests for the "AES CBC KYBER" file pipeline.

Algorithms/AES_Kyber_enc.py encapsulates a fresh 32-byte secret for the
receiver's Kyber public key (kyber1024 parameters) and uses it as the
AES-256-CBC key; Algorithms/AES_Kyber_dec.py decapsulates and decrypts.
The KEM is the educational implementation tested in test_kyber.py.  The
pipeline has no sender authentication and no integrity protection.
"""
import base64
import os
import random
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from Algorithms import Kyber_module as kyber
from Algorithms.AES_Kyber_dec import kyber_aes_decrypt_file
from Algorithms.AES_Kyber_enc import kyber_aes_encrypt_file

IV_HEX = "0f0e0d0c0b0a09080706050403020100"


def generate_keys(directory, label):
    public_path = str(directory / f"{label}_public.key")
    private_path = str(directory / f"{label}_private.key")
    kyber.keygen(public_path, private_path, kyber.KyberParams.kyber1024())
    return SimpleNamespace(public_path=public_path, private_path=private_path)


@pytest.fixture(scope="module")
def receiver(tmp_path_factory):
    return generate_keys(tmp_path_factory.mktemp("kyber_receiver"), "kyber")


@pytest.fixture(scope="module")
def outsider(tmp_path_factory):
    return generate_keys(tmp_path_factory.mktemp("kyber_outsider"), "kyber")


def encrypt(work_dir, receiver, name, data, iv_hex=IV_HEX):
    """Encrypt data for the receiver; return (summary, path of the .enc file)."""
    source = work_dir / name
    source.write_bytes(data)
    summary = kyber_aes_encrypt_file(receiver.public_path, str(source), iv_hex)
    stem = os.path.splitext(name)[0]
    return summary, work_dir / "Encrypted Files" / f"{stem}_Kyber" / f"{name}.enc"


def modify_base64_file(path, index):
    """Flip one bit of the binary content of a Base64-encoded file."""
    raw = bytearray(base64.b64decode(path.read_bytes()))
    raw[index] ^= 0x01
    path.write_bytes(base64.b64encode(bytes(raw)))


def assert_plaintext_not_recovered(work_dir, private_path, enc_path, name, data):
    """Decryption must fail, or at least not reproduce the original data.

    With a wrong AES key the PKCS#7 check fails for about 255 of 256 keys;
    for the rest, decryption "succeeds" and writes unrelated bytes.
    """
    try:
        kyber_aes_decrypt_file(private_path, str(enc_path))
    except ValueError:
        return
    assert (work_dir / "Decrypted Files" / name).read_bytes() != data


# ---------------------------------------------------------------- round trips

@pytest.mark.parametrize("size", [0, 1, 15, 16, 1000])
def test_round_trip(work_dir, receiver, size):
    data = random.Random(size).randbytes(size)
    _, enc_path = encrypt(work_dir, receiver, "document.bin", data)
    summary = kyber_aes_decrypt_file(receiver.private_path, str(enc_path))
    assert (work_dir / "Decrypted Files" / "document.bin").read_bytes() == data
    assert "Decryption complete" in summary


def test_output_files_can_be_opened_independently(work_dir, receiver):
    data = random.Random(21).randbytes(300)
    summary, enc_path = encrypt(work_dir, receiver, "payload.bin", data)
    folder = work_dir / "Encrypted Files" / "payload_Kyber"
    assert sorted(p.name for p in folder.iterdir()) == [
        "payload.bin.ct", "payload.bin.enc", "payload.bin.iv"]

    # .iv: the IV in Base64, stored in the clear.
    iv = base64.b64decode((folder / "payload.bin.iv").read_bytes(), validate=True)
    assert iv == bytes.fromhex(IV_HEX)

    # .ct: the KEM ciphertext in Base64 (1920 bytes for this implementation).
    kem_ciphertext = base64.b64decode((folder / "payload.bin.ct").read_bytes(), validate=True)
    assert len(kem_ciphertext) == 1920

    # .enc: AES-256-CBC with PKCS#7 padding under the decapsulated secret.
    secret = kyber.decapsulate(receiver.private_path, str(folder / "payload.bin.ct"),
                               kyber.KyberParams.kyber1024())
    assert len(secret) == 32
    ciphertext = base64.b64decode(enc_path.read_bytes(), validate=True)
    decryptor = Cipher(algorithms.AES(secret), modes.CBC(iv)).decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(decryptor.update(ciphertext) + decryptor.finalize()) + unpadder.finalize()
    assert plaintext == data

    # Quirk: the summary shown to the user contains the session key.
    assert secret.hex() in summary


def test_every_encryption_uses_a_fresh_session_key(work_dir, receiver):
    data = b"same file, same IV, different key" * 3
    _, enc_path = encrypt(work_dir, receiver, "document.bin", data)
    first = (enc_path.read_bytes(), enc_path.with_name("document.bin.ct").read_bytes())
    _, enc_path = encrypt(work_dir, receiver, "document.bin", data)
    second = (enc_path.read_bytes(), enc_path.with_name("document.bin.ct").read_bytes())
    assert first[0] != second[0]
    assert first[1] != second[1]


# ---------------------------------------------------------------- failure cases

def test_wrong_private_key_does_not_recover_the_plaintext(work_dir, receiver, outsider):
    data = random.Random(22).randbytes(500)
    _, enc_path = encrypt(work_dir, receiver, "document.bin", data)
    assert_plaintext_not_recovered(work_dir, outsider.private_path, enc_path, "document.bin", data)


def test_tampered_kem_ciphertext_does_not_recover_the_plaintext(work_dir, receiver):
    # Implicit rejection: decapsulation returns an unrelated key, no error.
    data = random.Random(23).randbytes(500)
    _, enc_path = encrypt(work_dir, receiver, "document.bin", data)
    modify_base64_file(enc_path.with_name("document.bin.ct"), 10)
    assert_plaintext_not_recovered(work_dir, receiver.private_path, enc_path, "document.bin", data)


def test_known_limitation_file_ciphertext_is_not_authenticated(work_dir, receiver):
    """CBC without a MAC: a modified .enc file decrypts without any error.

    Flipping one bit of ciphertext block 0 garbles plaintext block 0 and
    flips the same bit of plaintext block 1; the rest is unchanged.
    """
    data = random.Random(24).randbytes(64)
    _, enc_path = encrypt(work_dir, receiver, "document.bin", data)
    modify_base64_file(enc_path, 3)

    kyber_aes_decrypt_file(receiver.private_path, str(enc_path))
    restored = (work_dir / "Decrypted Files" / "document.bin").read_bytes()
    assert len(restored) == len(data)
    assert restored[:16] != data[:16]
    expected_second_block = bytearray(data[16:32])
    expected_second_block[3] ^= 0x01
    assert restored[16:32] == bytes(expected_second_block)
    assert restored[32:] == data[32:]


@pytest.mark.parametrize("iv_hex, message", [
    (IV_HEX[:30], "IV must be 16 bytes"),
    (IV_HEX + "00", "IV must be 16 bytes"),
    ("this is not hexadecimal, not at all", None),
])
def test_iv_must_be_32_hex_characters(work_dir, receiver, iv_hex, message):
    source = work_dir / "document.bin"
    source.write_bytes(b"data")
    with pytest.raises(ValueError, match=message):
        kyber_aes_encrypt_file(receiver.public_path, str(source), iv_hex)
    assert not (work_dir / "Encrypted Files").exists()
