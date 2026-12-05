"""End-to-end tests for the two KEM file pipelines.

- "ML-KEM-1024 + AES-GCM": Algorithms/AES_Kyber_enc.py and AES_Kyber_dec.py
- "X25519 + ML-KEM-768 + AES-GCM (hybrid)": Algorithms/AES_XWing_enc.py and AES_XWing_dec.py

Both derive an AES-256-GCM key from the KEM shared secret with HKDF-SHA256 and
write one authenticated container (Algorithms/envelope.py). Up to v1.0 the
Kyber pipeline used AES-256-CBC without authentication; a modified file now
fails to decrypt.
"""
import os
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from Algorithms import envelope, hybrid_kem, ml_kem
from Algorithms.AES_Kyber_dec import kyber_aes_decrypt_file
from Algorithms.AES_Kyber_enc import kyber_aes_encrypt_file
from Algorithms.AES_XWing_dec import xwing_decrypt_file
from Algorithms.AES_XWing_enc import xwing_encrypt_file
from Windows.key_files import generate_key_pair

SCHEMES = {
    "mlkem": SimpleNamespace(encrypt=kyber_aes_encrypt_file, decrypt=kyber_aes_decrypt_file,
                             suffix="_MLKEM", suite=envelope.SUITE_ML_KEM_1024, kem_ct=1568),
    "hybrid": SimpleNamespace(encrypt=xwing_encrypt_file, decrypt=xwing_decrypt_file,
                              suffix="_Hybrid", suite=envelope.SUITE_X25519_ML_KEM_768, kem_ct=1120),
}


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    out = {}
    for kind in SCHEMES:
        for who in ("receiver", "outsider"):
            base = tmp_path_factory.mktemp(f"{kind}_{who}")
            private_path, public_path = generate_key_pair(kind, str(base))
            out[kind, who] = SimpleNamespace(private_path=private_path, public_path=public_path)
    return out


def encrypt(work_dir, keys, kind, name, data):
    scheme = SCHEMES[kind]
    source = work_dir / name
    source.write_bytes(data)
    summary = scheme.encrypt(keys[kind, "receiver"].public_path, str(source))
    stem = os.path.splitext(name)[0]
    return summary, work_dir / "Encrypted Files" / f"{stem}{scheme.suffix}" / f"{name}.enc"


@pytest.mark.parametrize("kind", SCHEMES)
@pytest.mark.parametrize("size", [0, 1, 16, 5000])
def test_round_trip(work_dir, keys, kind, size):
    data = os.urandom(size)
    _, enc = encrypt(work_dir, keys, kind, "f.bin", data)
    SCHEMES[kind].decrypt(keys[kind, "receiver"].private_path, str(enc))
    assert (work_dir / "Decrypted Files" / "f.bin").read_bytes() == data


@pytest.mark.parametrize("kind", SCHEMES)
def test_container_can_be_opened_with_independent_code(work_dir, keys, kind):
    """Decapsulate, derive the key with HKDF and decrypt with the library's AES-GCM."""
    data = b"independent" * 7
    _, enc = encrypt(work_dir, keys, kind, "a.txt", data)
    raw = enc.read_bytes()
    scheme = SCHEMES[kind]
    assert raw[:6] == b"HPQE\x02" + bytes([scheme.suite])
    length = int.from_bytes(raw[6:8], "big")
    assert length == scheme.kem_ct
    kem_ct, nonce, ct = raw[8:8 + length], raw[8 + length:20 + length], raw[20 + length:]
    with open(keys[kind, "receiver"].private_path, "rb") as f:
        private = f.read()
    if kind == "mlkem":
        ss = ml_kem.decaps(private, kem_ct, ml_kem.ML_KEM_1024)
    else:
        ss = hybrid_kem.decaps(private, kem_ct)
    key = envelope.derive_key(ss, scheme.suite)
    assert AESGCM(key).decrypt(nonce, ct, raw[:20 + length]) == data


try:
    from cryptography.hazmat.primitives.asymmetric import mlkem as mlkem_lib
except ImportError:
    mlkem_lib = None


@pytest.mark.skipif(mlkem_lib is None, reason="cryptography without ML-KEM support")
def test_ml_kem_file_can_be_encrypted_by_the_library(work_dir):
    """Interoperability: a file encrypted with OpenSSL's ML-KEM-1024 is decrypted by our code."""
    from cryptography.hazmat.primitives import serialization
    d, z = os.urandom(32), os.urandom(32)
    ek, dk = ml_kem.keygen(ml_kem.ML_KEM_1024, d, z)
    lib_public = mlkem_lib.MLKEM1024PrivateKey.from_seed_bytes(d + z).public_key()
    assert lib_public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == ek
    ss, kem_ct = lib_public.encapsulate()
    container = envelope.seal(envelope.SUITE_ML_KEM_1024,
                              envelope.derive_key(ss, envelope.SUITE_ML_KEM_1024), kem_ct, b"from OpenSSL")
    (work_dir / "lib.txt.enc").write_bytes(container)
    (work_dir / "dk.key").write_bytes(dk)
    kyber_aes_decrypt_file(str(work_dir / "dk.key"), str(work_dir / "lib.txt.enc"))
    assert (work_dir / "Decrypted Files" / "lib.txt").read_bytes() == b"from OpenSSL"


@pytest.mark.parametrize("kind", SCHEMES)
def test_every_encryption_uses_a_fresh_kem_ciphertext(work_dir, keys, kind):
    _, enc = encrypt(work_dir, keys, kind, "s.txt", b"same")
    first = enc.read_bytes()
    _, enc = encrypt(work_dir, keys, kind, "s.txt", b"same")
    assert first[8:100] != enc.read_bytes()[8:100]


@pytest.mark.parametrize("kind", SCHEMES)
@pytest.mark.parametrize("where", ["suite", "kem_ciphertext", "kem_last_byte", "nonce", "body", "tag"])
def test_any_modification_is_detected(work_dir, keys, kind, where):
    _, enc = encrypt(work_dir, keys, kind, "t.txt", b"tamper" * 30)
    raw = bytearray(enc.read_bytes())
    n = SCHEMES[kind].kem_ct
    position = {"suite": 5, "kem_ciphertext": 8, "kem_last_byte": 7 + n, "nonce": 8 + n,
                "body": 20 + n, "tag": len(raw) - 1}[where]
    raw[position] ^= 0x01
    enc.write_bytes(bytes(raw))
    with pytest.raises(ValueError):
        SCHEMES[kind].decrypt(keys[kind, "receiver"].private_path, str(enc))
    assert not (work_dir / "Decrypted Files" / "t.txt").exists()


@pytest.mark.parametrize("kind", SCHEMES)
def test_wrong_private_key_is_rejected(work_dir, keys, kind):
    _, enc = encrypt(work_dir, keys, kind, "t.txt", b"data")
    with pytest.raises(envelope.DecryptionError, match="authentication failed"):
        SCHEMES[kind].decrypt(keys[kind, "outsider"].private_path, str(enc))


@pytest.mark.parametrize("kind", SCHEMES)
def test_key_of_the_wrong_type_is_refused(work_dir, keys, kind):
    other = "hybrid" if kind == "mlkem" else "mlkem"
    source = work_dir / "a.txt"
    source.write_bytes(b"a")
    with pytest.raises(ValueError, match="bytes expected"):
        SCHEMES[kind].encrypt(keys[other, "receiver"].public_path, str(source))


def test_known_limitation_kem_modes_do_not_authenticate_the_sender(work_dir, keys):
    """Anyone with the receiver's public key can create a file that decrypts correctly."""
    _, enc = encrypt(work_dir, keys, "hybrid", "forged.txt", b"from anybody")
    xwing_decrypt_file(keys["hybrid", "receiver"].private_path, str(enc))
    assert (work_dir / "Decrypted Files" / "forged.txt").read_bytes() == b"from anybody"
