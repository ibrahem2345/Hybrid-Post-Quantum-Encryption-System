"""
Textbook RSA: bare modular exponentiation without padding.

Used by the RSA pipeline up to v1.0. After graduation the pipeline moved to
RSA-OAEP and RSA-PSS (Algorithms/AES_Hybrid_enc.py); these functions are no
longer used by the application and stay only for tests/test_rsa_textbook.py,
which demonstrates why unpadded RSA is insecure (deterministic, malleable,
signatures that multiply into forgeries).
"""
def bytes_to_int(b):
    return int.from_bytes(b, byteorder='big')

def int_to_bytes(i, length):
    return i.to_bytes(length, byteorder='big')

def rsa_sign(hash_bytes, d, n):
    h_int = bytes_to_int(hash_bytes)
    sig_int = pow(h_int, d, n)
    k = (n.bit_length() + 7) // 8
    return int_to_bytes(sig_int, k)

def rsa_verify(signature_bytes, hash_bytes, e, n):
    sig_int = bytes_to_int(signature_bytes)
    hash_from_sig_int = pow(sig_int, e, n)
    hash_int = bytes_to_int(hash_bytes)
    return hash_from_sig_int == hash_int

def rsa_encrypt(message_bytes, e, n):
    m_int = bytes_to_int(message_bytes)
    c_int = pow(m_int, e, n)
    k = (n.bit_length() + 7) // 8
    return int_to_bytes(c_int, k)

def rsa_decrypt(ciphertext_bytes, d, n, expected_length=16):
    c_int = int.from_bytes(ciphertext_bytes, 'big')
    m_int = pow(c_int, d, n)
    decrypted = m_int.to_bytes((m_int.bit_length() + 7) // 8, 'big')

    # If expected length is specified (e.g., 16 bytes for AES), trim leading zeros if needed
    if expected_length is not None:
        if len(decrypted) < expected_length:
            # Pad from the left if too short
            decrypted = decrypted.rjust(expected_length, b'\x00')
        elif len(decrypted) > expected_length:
            # Trim extra padding (usually from RSA block size)
            decrypted = decrypted[-expected_length:]

    return decrypted
