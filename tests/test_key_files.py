"""Tests for Windows/key_files.py, the key generation behind the "Generate Keys" button."""
import pytest
from cryptography.hazmat.primitives import serialization

from Algorithms import hybrid_kem, ml_kem
from Windows.key_files import KEY_TYPES, KeysExistError, generate_key_pair


def test_rsa_key_pair(tmp_path):
    private_path, public_path = generate_key_pair("rsa", str(tmp_path))
    assert private_path.endswith("Rsa/private_key.pem")
    key = serialization.load_pem_private_key(open(private_path, "rb").read(), password=None)
    assert key.key_size == 2048
    public = serialization.load_pem_public_key(open(public_path, "rb").read())
    assert public.public_numbers() == key.public_key().public_numbers()


def test_ml_kem_key_pair(tmp_path):
    private_path, public_path = generate_key_pair("mlkem", str(tmp_path))
    ek, dk = open(public_path, "rb").read(), open(private_path, "rb").read()
    assert (len(ek), len(dk)) == (1568, 3168)
    assert ml_kem.check_decapsulation_key(dk, ml_kem.ML_KEM_1024)
    assert dk[1536:1536 + 1568] == ek


def test_hybrid_key_pair(tmp_path):
    private_path, public_path = generate_key_pair("hybrid", str(tmp_path))
    seed, pk = open(private_path, "rb").read(), open(public_path, "rb").read()
    assert len(seed) == 32 and len(pk) == 1216
    assert hybrid_kem.keygen(seed)[1] == pk


@pytest.mark.parametrize("kind", sorted(KEY_TYPES))
def test_existing_keys_are_never_overwritten(tmp_path, kind):
    private_path, _ = generate_key_pair(kind, str(tmp_path))
    before = open(private_path, "rb").read()
    with pytest.raises(KeysExistError):
        generate_key_pair(kind, str(tmp_path))
    assert open(private_path, "rb").read() == before
