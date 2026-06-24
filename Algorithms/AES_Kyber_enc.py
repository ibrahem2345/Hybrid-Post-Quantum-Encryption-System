import os
import base64
import binascii
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

from Algorithms.Kyber_module import *  # assumes encapsulate is imported from here


def kyber_aes_encrypt_file(kyber_public_key_file, input_file, iv_hex,):
    kyber_params = KyberParams.kyber1024()

    # --- 1. Encapsulate and derive AES key ---
    ct, aes_key = encapsulate(kyber_public_key_file, kyber_params)  # Returns (KyberCiphertext, AES key)
    # if(key_size !=16 or key_size !=24 or key_size!=32):
    #     raise ValueError("AES IV must be 16 bytes (32 hex characters)")
    # --- 2. Decode hex IV and validate lengths ---
    aes_iv = binascii.unhexlify(iv_hex)
    if len(aes_key) != 32:
        raise ValueError("Expected 32-byte AES key from Kyber, got something else")
    if len(aes_iv) != 16:
        raise ValueError("AES IV must be 16 bytes (32 hex characters)")

    # --- 3. Read plaintext ---
    with open(input_file, 'rb') as f:
        plaintext = f.read()

    # --- 4. Pad and encrypt with AES-256-CBC ---
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(aes_key[:32]), modes.CBC(aes_iv), backend=default_backend())  # AES-256
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    # --- 5. Save outputs (ciphertext, ct, iv) ---
    base_name = os.path.basename(input_file)
    out_dir = "Encrypted Files"
    os.makedirs(out_dir, exist_ok=True)

    folder_name = os.path.splitext(base_name)[0]+ "_Kyber"
    path = os.path.join(out_dir, folder_name)
    os.makedirs(path, exist_ok=True)

    with open(os.path.join(path, f"{base_name}.enc"), 'wb') as f:
        f.write(base64.b64encode(ciphertext))

    with open(os.path.join(path, f"{base_name}.ct"), 'wb') as f:
        f.write(base64.b64encode(ct))

    with open(os.path.join(path, f"{base_name}.iv"), 'wb') as f:
        f.write(base64.b64encode(aes_iv))

    aes_key_hex = binascii.hexlify(aes_key).decode()
    iv_hex_out = iv_hex.lower()  # already provided as hex
    ct_hex = binascii.hexlify(ct).decode()
    return (
        f"Kyber-AES Encryption complete \n"
        f"output_directory: {path} \n\n"
        f"aes_key_hex: {aes_key_hex} \n\n"
        f"iv_hex: {iv_hex_out} \n\n"
    )
