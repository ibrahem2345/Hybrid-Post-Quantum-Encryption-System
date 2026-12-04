"""Shared fixtures for the algorithm tests.

The algorithm modules write their results to "Encrypted Files/" and
"Decrypted Files/" below the current working directory, so every test that
touches the file system runs inside a temporary directory (``work_dir``).
"""
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


@pytest.fixture
def work_dir(tmp_path, monkeypatch):
    """Empty temporary directory that is also the current working directory."""
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _write_rsa_key_pair(directory, name):
    """Generate an RSA-2048 key pair in the PEM formats the application writes.

    The key-generation dialog of the file-transfer window stores the private
    key as unencrypted "traditional OpenSSL" PEM and the public key as
    SubjectPublicKeyInfo PEM; the same formats are used here.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_path = directory / f"{name}_private.pem"
    public_path = directory / f"{name}_public.pem"
    private_path.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    public_path.write_bytes(key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    numbers = key.private_numbers()
    return SimpleNamespace(
        private_path=str(private_path),
        public_path=str(public_path),
        n=numbers.public_numbers.n,
        e=numbers.public_numbers.e,
        d=numbers.d,
    )


@pytest.fixture(scope="session")
def rsa_keys(tmp_path_factory):
    """Three independent RSA-2048 key pairs: sender, receiver and an outsider.

    Each entry offers ``private_path`` and ``public_path`` (PEM files) and
    the integers ``n``, ``e`` and ``d``.  Generated once per test session
    because key generation is the slowest step of these tests.
    """
    directory = tmp_path_factory.mktemp("rsa_keys")
    return SimpleNamespace(
        sender=_write_rsa_key_pair(directory, "sender"),
        receiver=_write_rsa_key_pair(directory, "receiver"),
        outsider=_write_rsa_key_pair(directory, "outsider"),
    )
