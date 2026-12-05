"""Tests for the from-scratch X25519 in Algorithms/x25519.py (RFC 7748)."""
import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from Algorithms import x25519

RAW = serialization.Encoding.Raw


# RFC 7748, section 5.2
@pytest.mark.parametrize("k, u, expected", [
    ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
     "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
     "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
    ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
     "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a413",
     "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
])
def test_rfc_7748_vectors(k, u, expected):
    assert x25519.x25519(bytes.fromhex(k), bytes.fromhex(u)).hex() == expected


@pytest.mark.parametrize("iterations, expected", [
    (1, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"),
    (1000, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"),
])
def test_rfc_7748_iterated(iterations, expected):
    k = u = x25519.BASE_POINT
    for _ in range(iterations):
        k, u = x25519.x25519(k, u), k
    assert k.hex() == expected


def test_rfc_7748_diffie_hellman():
    a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    assert x25519.public_key(a).hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    assert x25519.public_key(b).hex() == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    assert x25519.shared_secret(a, x25519.public_key(b)).hex() == shared
    assert x25519.shared_secret(b, x25519.public_key(a)).hex() == shared


@pytest.mark.parametrize("trial", range(10))
def test_agrees_with_the_cryptography_library(trial):
    ours = os.urandom(32)
    peer = X25519PrivateKey.generate()
    peer_public = peer.public_key().public_bytes(RAW, serialization.PublicFormat.Raw)
    lib_ours = X25519PrivateKey.from_private_bytes(ours)
    assert x25519.public_key(ours) == lib_ours.public_key().public_bytes(RAW, serialization.PublicFormat.Raw)
    assert x25519.shared_secret(ours, peer_public) == peer.exchange(X25519PublicKey.from_public_bytes(
        x25519.public_key(ours)))


def test_low_order_point_is_refused():
    with pytest.raises(ValueError):
        x25519.shared_secret(os.urandom(32), bytes(32))


def test_top_bit_of_u_is_ignored():
    k = os.urandom(32)
    u = bytearray(x25519.public_key(os.urandom(32)))
    flipped = bytearray(u)
    flipped[31] ^= 0x80
    assert x25519.x25519(k, bytes(u)) == x25519.x25519(k, bytes(flipped))


def test_wrong_lengths_are_refused():
    with pytest.raises(ValueError):
        x25519.x25519(bytes(31), x25519.BASE_POINT)
    with pytest.raises(ValueError):
        x25519.x25519(bytes(32), bytes(33))
