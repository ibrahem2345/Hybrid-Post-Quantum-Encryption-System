import binascii
import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes, padding

from Algorithms.rsa_function import rsa_verify, rsa_decrypt


def decrypt_hybrid_file(receiver_private_key_path, sender_public_key_path, input_path):
    # --- Load Receiver RSA Private Key ---
    with open(receiver_private_key_path, "rb") as key_file:
        private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=None,
            backend=default_backend()
        )
    private_numbers = private_key.private_numbers()

    # --- Load Sender RSA Public Key ---
    with open(sender_public_key_path, "rb") as key_file:
        sender_public_key = serialization.load_pem_public_key(
            key_file.read(),
            backend=default_backend()
        )
    public_numbers = sender_public_key.public_numbers()

    base_name = os.path.basename(input_path)
    if base_name.endswith('.enc'):
        base_name = base_name[:-4]

    encrypted_folder = os.path.dirname(os.path.abspath(input_path))
    output_path = "Decrypted Files"
    os.makedirs(output_path, exist_ok=True)


    with open(os.path.join(encrypted_folder, base_name + ".key.enc"), "rb") as f:
        encrypted_key = base64.b64decode(f.read())

    with open(os.path.join(encrypted_folder, base_name + ".iv"), "rb") as f:
        iv = base64.b64decode(f.read())

    with open(os.path.join(encrypted_folder, base_name + ".enc"), "rb") as f:
        ciphertext = base64.b64decode(f.read())


    aes_key = rsa_decrypt(encrypted_key, private_numbers.d, private_numbers.public_numbers.n)


    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_combined_data = decryptor.update(ciphertext) + decryptor.finalize()


    unpadder = padding.PKCS7(128).unpadder()
    combined_data = unpadder.update(padded_combined_data) + unpadder.finalize()


    sig_len = int.from_bytes(combined_data[:4], 'big')
    signature = combined_data[4:4 + sig_len]
    plaintext = combined_data[4 + sig_len:]


    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    digest.update(plaintext)
    plaintext_hash = digest.finalize()

    if not rsa_verify(signature, plaintext_hash, public_numbers.e, public_numbers.n):
        raise ValueError("❌ Signature verification failed — file may have been tampered with.")


    output_file = os.path.join(output_path, base_name)
    with open(output_file, "wb") as f:
        f.write(plaintext)

    aes_key_hex = binascii.hexlify(aes_key).decode()
    sha256_hash_hex = plaintext_hash.hex()
    signature_hex = binascii.hexlify(signature).decode()
    return f"[✓] Decryption complete → {output_file} \n\n aes_key_hex: {aes_key_hex} \n\n sha256_hash_hex: {sha256_hash_hex} \n\n signature_hex: {signature_hex} \n\n"
