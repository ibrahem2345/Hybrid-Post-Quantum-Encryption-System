"""
Key generation for the "Generate Keys" button, without Tkinter so it can be tested.

Three key types are offered, each written to its own folder below Keys/:

- RSA-2048 (Keys/Rsa/): private_key.pem (unencrypted PKCS#1 PEM, as in v1.0)
  and public_key.pem (SubjectPublicKeyInfo PEM). Used for RSA-OAEP and RSA-PSS.
- ML-KEM-1024 (Keys/ML-KEM/): ml_kem_1024_private.key and
  ml_kem_1024_public.key, the raw decapsulation and encapsulation keys of FIPS 203.
- X25519 + ML-KEM-768 (Keys/Hybrid/): hybrid_private.key (the 32-byte X-Wing
  seed) and hybrid_public.key (1216 bytes).

Existing key files are never overwritten.
"""
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from Algorithms import hybrid_kem, ml_kem

KEY_TYPES = {
    "rsa": ("Rsa", "private_key.pem", "public_key.pem", "RSA-2048"),
    "mlkem": ("ML-KEM", "ml_kem_1024_private.key", "ml_kem_1024_public.key", "ML-KEM-1024"),
    "hybrid": ("Hybrid", "hybrid_private.key", "hybrid_public.key", "X25519 + ML-KEM-768"),
}


class KeysExistError(FileExistsError):
    pass


def generate_key_pair(kind: str, base_dir: str = "Keys"):
    """Write a key pair of the given kind; return (private_path, public_path)."""
    folder, private_name, public_name, label = KEY_TYPES[kind]
    directory = os.path.join(base_dir, folder)
    os.makedirs(directory, exist_ok=True)
    private_path = os.path.join(directory, private_name)
    public_path = os.path.join(directory, public_name)
    if os.path.exists(private_path) or os.path.exists(public_path):
        raise KeysExistError(f"{label} keys already exist in '{directory}'.")

    if kind == "rsa":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_bytes = key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.TraditionalOpenSSL,
                                          serialization.NoEncryption())
        public_bytes = key.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
    elif kind == "mlkem":
        public_bytes, private_bytes = ml_kem.keygen(ml_kem.ML_KEM_1024)
    else:
        private_bytes, public_bytes = hybrid_kem.keygen()

    with open(private_path, "wb") as f:
        f.write(private_bytes)
    with open(public_path, "wb") as f:
        f.write(public_bytes)
    return private_path, public_path
