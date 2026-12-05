"""
Hybrid pipeline, encryption side: X25519 + ML-KEM-768 (X-Wing) + HKDF-SHA256 + AES-256-GCM.

The file key is protected by two key-establishment mechanisms at once, so an
attacker must break both X25519 (classical, broken by Shor's algorithm on a
large quantum computer) and ML-KEM-768 (post-quantum, but much younger). This is
the recommended mode. See Algorithms/hybrid_kem.py.
"""
import hashlib
import os

from Algorithms import envelope, hybrid_kem
from Algorithms.AES_Kyber_enc import read_key_file


def xwing_encrypt_file(public_key_file, input_file):
    """Encrypt input_file for the owner of a hybrid (X-Wing) public key."""
    pk = read_key_file(public_key_file, hybrid_kem.PUBLIC_KEY_SIZE, "an X25519 + ML-KEM-768 public key")
    shared_secret, kem_ct = hybrid_kem.encaps(pk)
    aes_key = envelope.derive_key(shared_secret, envelope.SUITE_X25519_ML_KEM_768)

    with open(input_file, "rb") as f:
        plaintext = f.read()
    container = envelope.seal(envelope.SUITE_X25519_ML_KEM_768, aes_key, kem_ct, plaintext)

    path = envelope.output_folder(input_file, "_Hybrid")
    output_file = os.path.join(path, f"{os.path.basename(input_file)}.enc")
    with open(output_file, "wb") as f:
        f.write(container)

    return (
        f"Hybrid encryption complete\n"
        f"suite: {envelope.SUITE_NAMES[envelope.SUITE_X25519_ML_KEM_768]}\n"
        f"output_file: {output_file} ({len(container)} bytes)\n\n"
        f"hybrid ciphertext: {len(kem_ct)} bytes (ML-KEM-768 1088 + X25519 32)\n\n"
        f"sha256 of the file: {hashlib.sha256(plaintext).hexdigest()}\n"
    )
