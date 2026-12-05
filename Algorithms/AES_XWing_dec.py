"""Hybrid pipeline, decryption side. See Algorithms/AES_XWing_enc.py."""
import hashlib

from Algorithms import envelope, hybrid_kem
from Algorithms.AES_Kyber_enc import read_key_file


def xwing_decrypt_file(private_key_path, input_path):
    """Decrypt a container written by xwing_encrypt_file."""
    seed = read_key_file(private_key_path, hybrid_kem.SEED_SIZE, "an X25519 + ML-KEM-768 private key")
    with open(input_path, "rb") as f:
        env = envelope.Envelope.from_bytes(f.read(), envelope.SUITE_X25519_ML_KEM_768)
    if len(env.key_material) != hybrid_kem.CIPHERTEXT_SIZE:
        raise envelope.DecryptionError("hybrid ciphertext has the wrong length")
    shared_secret = hybrid_kem.decaps(seed, env.key_material)
    aes_key = envelope.derive_key(shared_secret, envelope.SUITE_X25519_ML_KEM_768)
    plaintext = envelope.open_sealed(env, aes_key)

    output_file = envelope.write_decrypted(input_path, plaintext)
    return (
        f"Hybrid decryption complete\n"
        f"output_file: {output_file}\n\n"
        f"sha256 of the file: {hashlib.sha256(plaintext).hexdigest()}\n"
    )
