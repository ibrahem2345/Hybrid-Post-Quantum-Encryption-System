"""
RSA pipeline, decryption side: unwrap with RSA-OAEP, decrypt and authenticate with
AES-256-GCM, then verify the sender's RSA-PSS signature. Nothing is written
unless every check passes. See Algorithms/AES_Hybrid_enc.py for the design.
"""
import hashlib
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes

from Algorithms import envelope
from Algorithms.AES_Hybrid_enc import (load_rsa_private_key, load_rsa_public_key, oaep, pss,
                                       signed_message)


def decrypt_hybrid_file(receiver_private_key_path, sender_public_key_path, input_path):
    """Decrypt a container written by hybrid_encrypt_file and verify its signature."""
    receiver_private_key = load_rsa_private_key(receiver_private_key_path)
    sender_public_key = load_rsa_public_key(sender_public_key_path)

    with open(input_path, "rb") as f:
        env = envelope.Envelope.from_bytes(f.read(), envelope.SUITE_RSA)

    try:
        aes_key = receiver_private_key.decrypt(env.key_material, oaep())
    except ValueError:
        raise envelope.DecryptionError(
            "the key could not be unwrapped: wrong private key, or the file was modified") from None
    if len(aes_key) != envelope.KEY_SIZE:
        raise envelope.DecryptionError("unwrapped key has the wrong length")
    inner = envelope.open_sealed(env, aes_key)

    sig_len = int.from_bytes(inner[:4], "big")
    if sig_len > len(inner) - 4:
        raise envelope.DecryptionError("malformed signature field")
    signature = inner[4:4 + sig_len]
    plaintext = inner[4 + sig_len:]

    try:
        sender_public_key.verify(signature, signed_message(receiver_private_key.public_key(), plaintext),
                                 pss(), hashes.SHA256())
    except InvalidSignature:
        raise ValueError("Signature verification failed: the file was not signed by this sender "
                         "or not for this receiver.") from None

    output_file = envelope.write_decrypted(input_path, plaintext)
    return (
        f"[OK] Decryption complete -> {output_file}\n\n"
        f"suite: {envelope.SUITE_NAMES[envelope.SUITE_RSA]}\n\n"
        f"sha256 of the file: {hashlib.sha256(plaintext).hexdigest()}\n\n"
        f"RSA-PSS signature verified ({len(signature)} bytes)\n"
    )
