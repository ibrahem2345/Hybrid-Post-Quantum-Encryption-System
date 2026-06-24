import os
import base64
import binascii
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

from Algorithms.rsa_function import rsa_sign, rsa_encrypt


def hybrid_encrypt_file(rsa_public_key_file, rsa_private_key_file, input_file, aes_key_hex, iv_hex):

    with open(rsa_public_key_file, 'rb') as f:
        public_key = serialization.load_pem_public_key(f.read(), backend=default_backend())
    public_numbers = public_key.public_numbers()


    with open(rsa_private_key_file, 'rb') as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())
    private_numbers = private_key.private_numbers()


    aes_key = binascii.unhexlify(aes_key_hex)
    aes_iv = binascii.unhexlify(iv_hex)
    if len(aes_key) != 16 or len(aes_iv) != 16:
        raise ValueError("AES key and IV must be 16 bytes (32 hex characters)")


    with open(input_file, 'rb') as f:
        plaintext = f.read()


    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    digest.update(plaintext)
    plaintext_hash = digest.finalize()
    signature = rsa_sign(plaintext_hash, private_numbers.d, private_numbers.public_numbers.n)


    sig_len = len(signature).to_bytes(4, byteorder='big')
    combined_data = sig_len + signature + plaintext


    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(combined_data) + padder.finalize()


    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(aes_iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()


    encrypted_key = rsa_encrypt(aes_key, public_numbers.e, public_numbers.n)


    base_name = os.path.basename(input_file)
    out_dir = "Encrypted Files"
    os.makedirs(out_dir, exist_ok=True)
    folder_name = os.path.splitext(base_name)[0]
    path = os.path.join(out_dir, folder_name)
    os.makedirs(path, exist_ok=True)


    with open(os.path.join(path, f"{base_name}.enc"), 'wb') as f:
        f.write(base64.b64encode(ciphertext))

    with open(os.path.join(path, f"{base_name}.key.enc"), 'wb') as f:
        f.write(base64.b64encode(encrypted_key))

    with open(os.path.join(path, f"{base_name}.iv"), 'wb') as f:
        f.write(base64.b64encode(aes_iv))
    # Convert signature to hex for readability
    signature_hex = binascii.hexlify(signature).decode()

    return f"Encryption complete \noutput_directory: {path} \n\naes_key_hex: {aes_key_hex} \n\nsha256_hash_hex: {plaintext_hash.hex()} \n\nsignature_hex: {signature_hex}\n"



