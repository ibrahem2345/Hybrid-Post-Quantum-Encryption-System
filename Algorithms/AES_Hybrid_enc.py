"""
RSA pipeline, encryption side: RSA-PSS signature, RSA-OAEP key wrap, AES-256-GCM.

v1.0 used textbook RSA (bare modular exponentiation) for both the signature and
the key wrap, and unauthenticated AES-128-CBC. This version keeps the same
sign-then-encrypt design but uses the standard padded schemes:

1. The sender signs, with RSA-PSS and SHA-256, a message made of a fixed label,
   the SHA-256 fingerprint of the receiver's public key and the file. Including
   the receiver's key means the receiver cannot decrypt the file and re-encrypt
   it to a third party while keeping the sender's signature valid
   ("surreptitious forwarding", Davis 2001).
2. Signature and file are encrypted with AES-256-GCM under a fresh random key.
3. That key is wrapped with RSA-OAEP (SHA-256) for the receiver.

The result is one container file (see Algorithms/envelope.py).
"""
import hashlib
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from Algorithms import envelope

SIGNATURE_LABEL = b"HPQE v2 RSA-PSS signature"
MIN_RSA_BITS = 2048


def oaep() -> padding.OAEP:
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def pss() -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


def public_key_fingerprint(public_key) -> bytes:
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).digest()


def signed_message(receiver_public_key, plaintext: bytes) -> bytes:
    return SIGNATURE_LABEL + public_key_fingerprint(receiver_public_key) + plaintext


def load_rsa_public_key(path):
    with open(path, "rb") as f:
        key = serialization.load_pem_public_key(f.read())
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < MIN_RSA_BITS:
        raise ValueError(f"{os.path.basename(path)} is not an RSA public key of at least {MIN_RSA_BITS} bits")
    return key


def load_rsa_private_key(path):
    with open(path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < MIN_RSA_BITS:
        raise ValueError(f"{os.path.basename(path)} is not an RSA private key of at least {MIN_RSA_BITS} bits")
    return key


def hybrid_encrypt_file(rsa_public_key_file, rsa_private_key_file, input_file):
    """Encrypt input_file for the owner of rsa_public_key_file, signed with rsa_private_key_file."""
    receiver_public_key = load_rsa_public_key(rsa_public_key_file)
    sender_private_key = load_rsa_private_key(rsa_private_key_file)

    with open(input_file, "rb") as f:
        plaintext = f.read()

    signature = sender_private_key.sign(signed_message(receiver_public_key, plaintext), pss(), hashes.SHA256())
    inner = len(signature).to_bytes(4, "big") + signature + plaintext

    aes_key = os.urandom(envelope.KEY_SIZE)
    wrapped_key = receiver_public_key.encrypt(aes_key, oaep())
    container = envelope.seal(envelope.SUITE_RSA, aes_key, wrapped_key, inner)

    base_name = os.path.basename(input_file)
    path = envelope.output_folder(input_file, "")
    output_file = os.path.join(path, f"{base_name}.enc")
    with open(output_file, "wb") as f:
        f.write(container)

    return (
        f"Encryption complete\n"
        f"suite: {envelope.SUITE_NAMES[envelope.SUITE_RSA]}\n"
        f"output_file: {output_file} ({len(container)} bytes)\n\n"
        f"sha256 of the file: {hashlib.sha256(plaintext).hexdigest()}\n\n"
        f"RSA-PSS signature ({len(signature)} bytes): {signature.hex()}\n\n"
        f"RSA-OAEP wrapped key: {len(wrapped_key)} bytes\n"
    )
