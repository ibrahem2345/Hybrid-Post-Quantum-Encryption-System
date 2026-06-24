s_box = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
    0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
    0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
    0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
    0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
    0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
    0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
    0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
    0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
    0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]

r_con = [
    [0x00, 0x00, 0x00, 0x00],
    [0x01, 0x00, 0x00, 0x00],
    [0x02, 0x00, 0x00, 0x00],
    [0x04, 0x00, 0x00, 0x00],
    [0x08, 0x00, 0x00, 0x00],
    [0x10, 0x00, 0x00, 0x00],
    [0x20, 0x00, 0x00, 0x00],
    [0x40, 0x00, 0x00, 0x00],
    [0x80, 0x00, 0x00, 0x00],
    [0x1b, 0x00, 0x00, 0x00],
    [0x36, 0x00, 0x00, 0x00]
]


def sub_word(word):
    return [s_box[b] for b in word]


def rot_word(word):
    return word[1:] + word[:1]


def key_expansion(key):
    if len(key) != 16:
        raise ValueError("Key must be 16 bytes long for AES-128.")
    num_words = 44
    w = []
    for i in range(4):
        w.append(key[4 * i: 4 * (i + 1)])
    for i in range(4, num_words):
        temp = w[i - 1][:]
        if i % 4 == 0:
            temp = rot_word(temp)
            temp = sub_word(temp)
            rcon = r_con[i // 4]
            temp = [t ^ r for t, r in zip(temp, rcon)]
        new_word = [a ^ b for a, b in zip(w[i - 4], temp)]
        w.append(new_word)
    return w


def format_round_keys(expanded_key):
    round_keys = []
    for i in range(0, len(expanded_key), 4):
        round_key = []
        for j in range(4):
            round_key += expanded_key[i + j]
        round_keys.append(round_key)
    return round_keys


def bytes2matrix(text):
    return [list(text[i::4]) for i in range(4)]


def matrix2bytes(matrix):
    res = []
    for i in range(4):
        for j in range(4):
            res.append(matrix[j][i])
    return res


def add_round_key(state, round_key):
    for i in range(4):
        for j in range(4):
            state[i][j] ^= round_key[i][j]


def sub_bytes(state):
    for i in range(4):
        for j in range(4):
            state[i][j] = s_box[state[i][j]]


def shift_rows(state):
    state[1] = state[1][1:] + state[1][:1]  # Shift row 1
    state[2] = state[2][2:] + state[2][:2]  # Shift row 2
    state[3] = state[3][3:] + state[3][:3]  # Shift row 3


def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi_bit = a & 0x80
        a = (a << 1) & 0xFF
        if hi_bit:
            a ^= 0x1b
        b >>= 1
    return p


def mix_single_column(column):
    c0, c1, c2, c3 = column
    new0 = gmul(c0, 2) ^ gmul(c1, 3) ^ c2 ^ c3
    new1 = c0 ^ gmul(c1, 2) ^ gmul(c2, 3) ^ c3
    new2 = c0 ^ c1 ^ gmul(c2, 2) ^ gmul(c3, 3)
    new3 = gmul(c0, 3) ^ c1 ^ c2 ^ gmul(c3, 2)
    return [new0, new1, new2, new3]


def mix_columns(state):
    for j in range(4):
        col = [state[i][j] for i in range(4)]
        mixed = mix_single_column(col)
        for i in range(4):
            state[i][j] = mixed[i]


def aes_encrypt_block(plaintext_block, key):
    expanded_key = key_expansion(key)
    round_keys = format_round_keys(expanded_key)
    state = bytes2matrix(plaintext_block)
    # Initial round key addition
    rk = bytes2matrix(round_keys[0])
    add_round_key(state, rk)
    # 9 full rounds
    for rnd in range(1, 10):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        rk = bytes2matrix(round_keys[rnd])
        add_round_key(state, rk)
    # Final round (no MixColumns)
    sub_bytes(state)
    shift_rows(state)
    rk = bytes2matrix(round_keys[10])
    add_round_key(state, rk)
    return matrix2bytes(state)


def pkcs7_pad(data):
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)


def aes_encrypt1(plaintext_bytes, key_bytes, iv_bytes):
    if len(key_bytes) != 16:
        raise ValueError("Key must be 16 bytes long for AES-128.")
    if len(iv_bytes) != 16:
        raise ValueError("IV must be 16 bytes long.")
    ciphertext = []
    prev = list(iv_bytes)
    # Process data in 16-byte blocks.
    for i in range(0, len(plaintext_bytes), 16):
        block = list(plaintext_bytes[i:i + 16])
        # XOR with previous ciphertext block (or IV for the first block).
        block = [b ^ p for b, p in zip(block, prev)]
        encrypted_block = aes_encrypt_block(block, list(key_bytes))
        ciphertext.extend(encrypted_block)
        prev = encrypted_block  # Update the previous block
    return bytes(ciphertext)


base64_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def base64_encode(data_bytes):
    encoded = ""
    # Process input data 3 bytes at a time.
    for i in range(0, len(data_bytes), 3):
        block = data_bytes[i:i + 3]
        buffer = 0
        for b in block:
            buffer = (buffer << 8) | b
        block_len = len(block)
        buffer <<= (3 - block_len) * 8  # pad buffer if block is less than 3 bytes
        for j in range(18, -1, -6):
            index = (buffer >> j) & 0x3F
            encoded += base64_alphabet[index]
        if block_len < 3:
            encoded = encoded[: - (3 - block_len)] + "=" * (3 - block_len)
    return encoded


def process_key_input(key_str):
    key_bytes = key_str.encode("utf-8")
    if len(key_bytes) < 16:
        key_bytes = key_bytes.ljust(16, b'\0')
    elif len(key_bytes) > 16:
        key_bytes = key_bytes[:16]
    return key_bytes


def process_iv_input(iv_str):
    iv_bytes = iv_str.encode("utf-8")
    if len(iv_bytes) < 16:
        iv_bytes = iv_bytes.ljust(16, b'\0')
    elif len(iv_bytes) > 16:
        iv_bytes = iv_bytes[:16]
    return iv_bytes


def aes_encrypt(plaintext, key, iv):


    assert len(key) == 16, "Only 128-bit keys are supported"
    assert len(iv) == 16, "IV must be 16 bytes"



    plaintext_str = plaintext
    plaintext_bytes = plaintext_str.encode("utf-8")
    plaintext_padded = pkcs7_pad(plaintext_bytes)

    key_bytes = process_key_input(key)
    iv_bytes = process_iv_input(iv)

    ciphertext_bytes = aes_encrypt1(plaintext_padded, key_bytes, iv_bytes)

    cipher_text_b64 = base64_encode(ciphertext_bytes)
    return cipher_text_b64
