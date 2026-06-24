import binascii
import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes, padding

from Algorithms.Kyber_module import *
from Algorithms.rsa_function import rsa_verify, rsa_decrypt


def kyber_aes_decrypt_file(receiver_private_key_path, input_path):
    kyber_params = KyberParams.kyber1024()

    base_name = os.path.basename(input_path)
    if base_name.endswith('.enc'):
        base_name = base_name[:-4]

    encrypted_folder = os.path.dirname(os.path.abspath(input_path))
    output_path = "Decrypted Files"
    os.makedirs(output_path, exist_ok=True)
    ct_path = os.path.join(encrypted_folder, base_name + ".ct")
    aes_key = decapsulate(receiver_private_key_path, ct_path, kyber_params)

    with open(os.path.join(encrypted_folder, base_name + ".iv"), "rb") as f:
        iv = base64.b64decode(f.read())
    assert len(iv) == 16, "IV length should be 16 bytes"
    with open(os.path.join(encrypted_folder, base_name + ".enc"), "rb") as f:
        ciphertext = base64.b64decode(f.read())

    cipher = Cipher(algorithms.AES(aes_key[:32]), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_combined_data = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_combined_data) + unpadder.finalize()

    output_file = os.path.join(output_path, base_name)
    with open(output_file, "wb") as f:
        f.write(plaintext)

    aes_key_hex = binascii.hexlify(aes_key).decode()
    iv_hex = binascii.hexlify(iv).decode()
    return (
        f"Kyber-AES Decryption complete \n"
        f"output_file: {output_file} \n\n"
        f"aes_key_hex: {aes_key_hex} \n\n"
        f"iv_hex: {iv_hex} \n\n"
    )
