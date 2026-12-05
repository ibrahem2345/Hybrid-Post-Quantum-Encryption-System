"""
Container format and authenticated encryption shared by the three file pipelines.

Every encrypted file is one self-describing binary file:

    offset  size      field
    0       4         magic "HPQE"
    4       1         format version, 2 (v1.0 wrote three loose Base64 files)
    5       1         suite: 1 = RSA-OAEP + RSA-PSS, 2 = ML-KEM-1024, 3 = X25519 + ML-KEM-768
    6       2         length L of the key-establishment field, big endian
    8       L         RSA-OAEP wrapped key, or KEM ciphertext
    8 + L   12        AES-GCM nonce
    20 + L  rest      AES-256-GCM ciphertext followed by its 16-byte tag

The whole header (bytes 0 to 20 + L) is passed to AES-GCM as associated data,
so changing any byte of the file, including the suite or the KEM ciphertext,
makes decryption fail instead of producing different plaintext.

For the two KEM suites the AES key is derived from the KEM shared secret with
HKDF-SHA256 and a label that names the suite (domain separation), so a shared
secret can never be reused as a key for a different suite or purpose.

AES-GCM, HKDF and SHA-256 come from the `cryptography` library: the point of
these pipelines is a correct, authenticated design, while the from-scratch
AES of the modes "AES CBC" and "AES CBC FILE" stays as the study code.
"""
import os
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"HPQE"
VERSION = 2
NONCE_SIZE = 12
KEY_SIZE = 32

SUITE_RSA = 1
SUITE_ML_KEM_1024 = 2
SUITE_X25519_ML_KEM_768 = 3
SUITE_NAMES = {
    SUITE_RSA: "RSA-OAEP-SHA256 + RSA-PSS-SHA256 + AES-256-GCM",
    SUITE_ML_KEM_1024: "ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM",
    SUITE_X25519_ML_KEM_768: "X25519 + ML-KEM-768 (X-Wing) + HKDF-SHA256 + AES-256-GCM",
}

_HEADER = struct.Struct(">4sBBH")


class DecryptionError(ValueError):
    """The file is not a valid container, or it was modified, or the key is wrong."""


@dataclass
class Envelope:
    suite: int
    key_material: bytes       # wrapped key or KEM ciphertext
    nonce: bytes
    ciphertext: bytes         # includes the GCM tag

    def header(self) -> bytes:
        return (_HEADER.pack(MAGIC, VERSION, self.suite, len(self.key_material))
                + self.key_material + self.nonce)

    def to_bytes(self) -> bytes:
        return self.header() + self.ciphertext

    @classmethod
    def from_bytes(cls, data: bytes, expected_suite: int) -> "Envelope":
        if len(data) < _HEADER.size:
            raise DecryptionError("file is too short to be an encrypted container")
        magic, version, suite, length = _HEADER.unpack_from(data)
        if magic != MAGIC:
            raise DecryptionError("not an encrypted container of this application "
                                  "(files written by v1.0 use the old format)")
        if version != VERSION:
            raise DecryptionError(f"unsupported container version {version}")
        if suite != expected_suite:
            raise DecryptionError(f"this file was encrypted with {SUITE_NAMES.get(suite, suite)}; "
                                  f"choose that mode to decrypt it")
        start = _HEADER.size
        if len(data) < start + length + NONCE_SIZE + 16:
            raise DecryptionError("container is truncated")
        key_material = data[start:start + length]
        nonce = data[start + length:start + length + NONCE_SIZE]
        ciphertext = data[start + length + NONCE_SIZE:]
        return cls(suite, key_material, nonce, ciphertext)


def derive_key(shared_secret: bytes, suite: int) -> bytes:
    """HKDF-SHA256 from a KEM shared secret to an AES-256 key, bound to the suite."""
    info = b"HPQE v2 file key | " + SUITE_NAMES[suite].encode()
    return HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=None, info=info).derive(shared_secret)


def seal(suite: int, key: bytes, key_material: bytes, plaintext: bytes) -> bytes:
    """Encrypt plaintext with AES-256-GCM under a fresh random nonce; return the container."""
    env = Envelope(suite, key_material, os.urandom(NONCE_SIZE), b"")
    env.ciphertext = AESGCM(key).encrypt(env.nonce, plaintext, env.header())
    return env.to_bytes()


def open_sealed(env: Envelope, key: bytes) -> bytes:
    """Decrypt and authenticate; raises DecryptionError on any modification or wrong key."""
    try:
        return AESGCM(key).decrypt(env.nonce, env.ciphertext, env.header())
    except InvalidTag:
        raise DecryptionError("authentication failed: the file was modified or the key is wrong") from None


def output_folder(input_file: str, suffix: str) -> str:
    stem = os.path.splitext(os.path.basename(input_file))[0]
    path = os.path.join("Encrypted Files", stem + suffix)
    os.makedirs(path, exist_ok=True)
    return path


def write_decrypted(input_path: str, plaintext: bytes) -> str:
    base_name = os.path.basename(input_path)
    if base_name.endswith(".enc"):
        base_name = base_name[:-4]
    os.makedirs("Decrypted Files", exist_ok=True)
    output_file = os.path.join("Decrypted Files", base_name)
    with open(output_file, "wb") as f:
        f.write(plaintext)
    return output_file
