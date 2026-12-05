"""
ML-KEM pipeline, decryption side. See Algorithms/AES_Kyber_enc.py.

A modified KEM ciphertext is not detected by ML-KEM itself (implicit rejection
returns a pseudorandom key); it is detected one step later, because that key
fails the AES-GCM authentication.
"""
import hashlib

from Algorithms import envelope, ml_kem
from Algorithms.AES_Kyber_enc import PARAMS, read_key_file


def kyber_aes_decrypt_file(receiver_private_key_path, input_path):
    """Decrypt a container written by kyber_aes_encrypt_file."""
    dk = read_key_file(receiver_private_key_path, PARAMS.dk_size, f"an {PARAMS.name} private key")
    with open(input_path, "rb") as f:
        env = envelope.Envelope.from_bytes(f.read(), envelope.SUITE_ML_KEM_1024)
    if len(env.key_material) != PARAMS.ct_size:
        raise envelope.DecryptionError("KEM ciphertext has the wrong length")
    shared_secret = ml_kem.decaps(dk, env.key_material, PARAMS)
    aes_key = envelope.derive_key(shared_secret, envelope.SUITE_ML_KEM_1024)
    plaintext = envelope.open_sealed(env, aes_key)

    output_file = envelope.write_decrypted(input_path, plaintext)
    return (
        f"ML-KEM decryption complete\n"
        f"output_file: {output_file}\n\n"
        f"sha256 of the file: {hashlib.sha256(plaintext).hexdigest()}\n"
    )
