"""
ML-KEM pipeline, encryption side: ML-KEM-1024 (FIPS 203) + HKDF-SHA256 + AES-256-GCM.

The sender encapsulates to the receiver's ML-KEM-1024 encapsulation key with
this project's own implementation (Algorithms/ml_kem.py), derives the file key
from the shared secret with HKDF, and encrypts the file with AES-256-GCM. The
KEM ciphertext travels inside the container header, which GCM authenticates.

As in v1.0 there is no sender authentication in this mode: anyone who has the
receiver's public key can produce a valid file. Integrity against modification
in transit is new: a modified file is rejected.
"""
import hashlib
import os

from Algorithms import envelope, ml_kem

PARAMS = ml_kem.ML_KEM_1024


def read_key_file(path: str, expected_size: int, what: str) -> bytes:
    with open(path, "rb") as f:
        data = f.read()
    if len(data) != expected_size:
        raise ValueError(f"{os.path.basename(path)} is not {what} "
                         f"({expected_size} bytes expected, {len(data)} found)")
    return data


def kyber_aes_encrypt_file(kyber_public_key_file, input_file):
    """Encrypt input_file for the owner of an ML-KEM-1024 encapsulation key."""
    ek = read_key_file(kyber_public_key_file, PARAMS.ek_size, f"an {PARAMS.name} public key")
    shared_secret, kem_ct = ml_kem.encaps(ek, PARAMS)
    aes_key = envelope.derive_key(shared_secret, envelope.SUITE_ML_KEM_1024)

    with open(input_file, "rb") as f:
        plaintext = f.read()
    container = envelope.seal(envelope.SUITE_ML_KEM_1024, aes_key, kem_ct, plaintext)

    path = envelope.output_folder(input_file, "_MLKEM")
    output_file = os.path.join(path, f"{os.path.basename(input_file)}.enc")
    with open(output_file, "wb") as f:
        f.write(container)

    return (
        f"ML-KEM encryption complete\n"
        f"suite: {envelope.SUITE_NAMES[envelope.SUITE_ML_KEM_1024]}\n"
        f"output_file: {output_file} ({len(container)} bytes)\n\n"
        f"KEM ciphertext: {len(kem_ct)} bytes\n\n"
        f"sha256 of the file: {hashlib.sha256(plaintext).hexdigest()}\n"
    )
