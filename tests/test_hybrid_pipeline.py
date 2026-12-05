"""End-to-end tests for the RSA file pipeline ("RSA-OAEP + AES-GCM (signed)").

Algorithms/AES_Hybrid_enc.py signs the file with RSA-PSS (bound to the
receiver's key), encrypts signature and file with AES-256-GCM and wraps the
key with RSA-OAEP; Algorithms/AES_Hybrid_dec.py reverses the steps. The output
is one container file (Algorithms/envelope.py). Up to v1.0 this pipeline used
textbook RSA and AES-128-CBC; those properties are now absent and the tests
check that modifications are detected.
"""
import hashlib
import os

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from Algorithms import envelope
from Algorithms.AES_Hybrid_dec import decrypt_hybrid_file
from Algorithms.AES_Hybrid_enc import hybrid_encrypt_file


def encrypt(work_dir, rsa_keys, name, data, receiver=None, sender=None):
    receiver = receiver or rsa_keys.receiver
    sender = sender or rsa_keys.sender
    source = work_dir / name
    source.write_bytes(data)
    summary = hybrid_encrypt_file(receiver.public_path, sender.private_path, str(source))
    stem = os.path.splitext(name)[0]
    return summary, work_dir / "Encrypted Files" / stem / f"{name}.enc"


def decrypt(rsa_keys, enc_path, receiver=None, sender=None):
    receiver = receiver or rsa_keys.receiver
    sender = sender or rsa_keys.sender
    return decrypt_hybrid_file(receiver.private_path, sender.public_path, str(enc_path))


def load_private(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


@pytest.mark.parametrize("size", [0, 1, 15, 16, 1000, 100_000])
def test_round_trip(work_dir, rsa_keys, size):
    data = os.urandom(size)
    _, enc = encrypt(work_dir, rsa_keys, "doc.bin", data)
    summary = decrypt(rsa_keys, enc)
    assert (work_dir / "Decrypted Files" / "doc.bin").read_bytes() == data
    assert hashlib.sha256(data).hexdigest() in summary


def test_one_container_file_is_written(work_dir, rsa_keys):
    summary, enc = encrypt(work_dir, rsa_keys, "report.pdf", b"%PDF-1.7 test")
    assert sorted(p.name for p in enc.parent.iterdir()) == ["report.pdf.enc"]
    assert enc.read_bytes()[:6] == b"HPQE\x02\x01"
    assert "RSA-OAEP" in summary
    # The key is never printed.
    assert "aes_key" not in summary


def test_container_can_be_opened_with_independent_code(work_dir, rsa_keys):
    data = b"independent check " * 10
    _, enc = encrypt(work_dir, rsa_keys, "a.txt", data)
    raw = enc.read_bytes()
    length = int.from_bytes(raw[6:8], "big")
    wrapped, nonce, ct = raw[8:8 + length], raw[8 + length:20 + length], raw[20 + length:]
    assert length == 256                                   # RSA-2048 OAEP block
    key = load_private(rsa_keys.receiver.private_path).decrypt(
        wrapped, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None))
    inner = AESGCM(key).decrypt(nonce, ct, raw[:20 + length])
    sig_len = int.from_bytes(inner[:4], "big")
    assert inner[4 + sig_len:] == data


def test_every_encryption_uses_a_fresh_key_and_nonce(work_dir, rsa_keys):
    _, enc = encrypt(work_dir, rsa_keys, "same.txt", b"same")
    first = enc.read_bytes()
    _, enc = encrypt(work_dir, rsa_keys, "same.txt", b"same")
    second = enc.read_bytes()
    assert first[8:264] != second[8:264]          # RSA-OAEP is randomised
    assert first[264:276] != second[264:276]      # fresh nonce


@pytest.mark.parametrize("position", [4, 5, 8, 100, 263, 264, 275, 276, -17, -1])
def test_any_modified_byte_is_rejected(work_dir, rsa_keys, position):
    _, enc = encrypt(work_dir, rsa_keys, "t.txt", b"tamper me" * 20)
    raw = bytearray(enc.read_bytes())
    raw[position] ^= 0x01
    enc.write_bytes(bytes(raw))
    with pytest.raises(ValueError):
        decrypt(rsa_keys, enc)
    assert not (work_dir / "Decrypted Files" / "t.txt").exists()


def test_truncated_file_is_rejected(work_dir, rsa_keys):
    _, enc = encrypt(work_dir, rsa_keys, "t.txt", b"data")
    enc.write_bytes(enc.read_bytes()[:-1])
    with pytest.raises(ValueError):
        decrypt(rsa_keys, enc)


def test_wrong_receiver_private_key_is_rejected(work_dir, rsa_keys):
    _, enc = encrypt(work_dir, rsa_keys, "t.txt", b"data")
    with pytest.raises(envelope.DecryptionError, match="unwrapped"):
        decrypt(rsa_keys, enc, receiver=rsa_keys.outsider)


def test_wrong_sender_public_key_is_rejected(work_dir, rsa_keys):
    _, enc = encrypt(work_dir, rsa_keys, "t.txt", b"data")
    with pytest.raises(ValueError, match="Signature verification failed"):
        decrypt(rsa_keys, enc, sender=rsa_keys.outsider)
    assert not (work_dir / "Decrypted Files" / "t.txt").exists()


def test_signature_cannot_be_forwarded_to_another_receiver(work_dir, rsa_keys):
    """The receiver decrypts a signed file and re-encrypts the inner part to a third party.

    The signature covers the fingerprint of the original receiver's key, so the
    third party's verification fails (surreptitious forwarding is prevented).
    """
    _, enc = encrypt(work_dir, rsa_keys, "t.txt", b"signed for the receiver")
    raw = enc.read_bytes()
    receiver_key = load_private(rsa_keys.receiver.private_path)
    oaep = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
    key = receiver_key.decrypt(raw[8:264], oaep)
    inner = AESGCM(key).decrypt(raw[264:276], raw[276:], raw[:276])

    outsider_public = load_private(rsa_keys.outsider.private_path).public_key()
    forwarded = envelope.seal(envelope.SUITE_RSA, key, outsider_public.encrypt(key, oaep), inner)
    enc.write_bytes(forwarded)
    with pytest.raises(ValueError, match="Signature verification failed"):
        decrypt(rsa_keys, enc, receiver=rsa_keys.outsider)


def test_file_of_another_mode_is_refused_with_a_clear_message(work_dir, rsa_keys):
    enc = work_dir / "x.enc"
    enc.write_bytes(envelope.seal(envelope.SUITE_ML_KEM_1024, bytes(32), bytes(1568), b"x"))
    with pytest.raises(envelope.DecryptionError, match="ML-KEM-1024"):
        decrypt(rsa_keys, enc)


def test_v1_files_are_refused(work_dir, rsa_keys):
    enc = work_dir / "old.enc"
    enc.write_bytes(b"U2FsdGVkX1+v1.0 Base64 ciphertext=")
    with pytest.raises(envelope.DecryptionError, match="v1.0"):
        decrypt(rsa_keys, enc)


def test_small_rsa_keys_are_refused(work_dir, rsa_keys, tmp_path):
    from cryptography.hazmat.primitives.asymmetric import rsa
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    path = tmp_path / "small.pem"
    path.write_bytes(small.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))
    source = work_dir / "a.txt"
    source.write_bytes(b"a")
    with pytest.raises(ValueError, match="2048"):
        hybrid_encrypt_file(str(path), rsa_keys.sender.private_path, str(source))
