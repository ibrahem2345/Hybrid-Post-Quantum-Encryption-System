"""
X25519 Diffie-Hellman (RFC 7748, section 5), written from scratch for study.

The scalar multiplication uses the Montgomery ladder on Curve25519 with
projective x-coordinates, exactly as in the pseudocode of RFC 7748. It is
tested against the RFC's test vectors, including the iterated ones, and
against the X25519 implementation of the `cryptography` library.

Python integers are not constant time, so this code leaks timing information
about the scalar. Do not use it to protect real data.
"""
import os

P = 2 ** 255 - 19
A24 = 121665                      # (486662 - 2) / 4
BASE_POINT = (9).to_bytes(32, "little")


def decode_scalar(k: bytes) -> int:
    """Clamp a 32-byte scalar: clear the 3 low bits and the top bit, set bit 254."""
    if len(k) != 32:
        raise ValueError("X25519 scalars are 32 bytes")
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def decode_u_coordinate(u: bytes) -> int:
    """Read a u-coordinate; the top bit is ignored and values >= p are reduced."""
    if len(u) != 32:
        raise ValueError("X25519 u-coordinates are 32 bytes")
    b = bytearray(u)
    b[31] &= 127
    return int.from_bytes(b, "little") % P


def encode_u_coordinate(u: int) -> bytes:
    return (u % P).to_bytes(32, "little")


def x25519(k: bytes, u: bytes) -> bytes:
    """The function X25519(k, u) of RFC 7748: Montgomery ladder over 255 bits."""
    scalar = decode_scalar(k)
    x1 = decode_u_coordinate(u)
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in reversed(range(255)):
        k_t = (scalar >> t) & 1
        swap ^= k_t
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = k_t

        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return encode_u_coordinate(x2 * pow(z2, P - 2, P))


def generate_private_key() -> bytes:
    return os.urandom(32)


def public_key(private_key: bytes) -> bytes:
    return x25519(private_key, BASE_POINT)


def shared_secret(private_key: bytes, peer_public_key: bytes) -> bytes:
    """Diffie-Hellman output; refuses the all-zero result (RFC 7748, section 6.1)."""
    secret = x25519(private_key, peer_public_key)
    if secret == bytes(32):
        raise ValueError("X25519 produced the all-zero value: low-order peer public key")
    return secret
