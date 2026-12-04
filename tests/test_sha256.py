"""Tests for the from-scratch SHA-256 in Algorithms/sha256.py.

The digest is compared with published FIPS 180-4 example values and with
hashlib, with particular attention to the message lengths at which the
padding spills into an additional block.
"""
import hashlib
import random

import pytest

from Algorithms.sha256 import sha256

# FIPS 180-4 / NIST example values.
KNOWN_ANSWERS = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
]


@pytest.mark.parametrize("message, digest", KNOWN_ANSWERS)
def test_known_answers(message, digest):
    assert sha256(message) == digest


# 55 bytes is the longest message that fits one block together with its
# padding; 56 to 64 bytes need a second block; the pattern repeats at 119/120.
@pytest.mark.parametrize("length", [1, 54, 55, 56, 57, 63, 64, 65, 119, 120, 121, 127, 128, 129])
def test_padding_boundaries_match_hashlib(length):
    message = bytes((7 * i + length) % 256 for i in range(length))
    assert sha256(message) == hashlib.sha256(message).hexdigest()


@pytest.mark.parametrize("length", [1000, 4096, 10_001])
def test_long_random_messages_match_hashlib(length):
    message = random.Random(length).randbytes(length)
    assert sha256(message) == hashlib.sha256(message).hexdigest()


def test_every_length_up_to_two_blocks_matches_hashlib():
    rng = random.Random(256)
    for length in range(0, 130):
        message = rng.randbytes(length)
        assert sha256(message) == hashlib.sha256(message).hexdigest(), length


@pytest.mark.parametrize("text", [
    "abc",
    "The quick brown fox jumps over the lazy dog",
    "مرحبا بالعالم",
])
def test_text_is_hashed_as_utf8(text):
    assert sha256(text) == hashlib.sha256(text.encode("utf-8")).hexdigest()


@pytest.mark.parametrize("wrapper", [bytes, bytearray, memoryview])
def test_bytes_like_inputs_are_accepted(wrapper):
    data = b"bytes-like input"
    assert sha256(wrapper(data)) == hashlib.sha256(data).hexdigest()


def test_result_is_lowercase_hex_and_is_also_printed(capsys):
    # Quirk: besides returning the digest, every call prints it to stdout as
    # eight space-separated 32-bit words.
    digest = sha256(b"abc")
    assert len(digest) == 64
    assert digest == digest.lower()
    words = [digest[i:i + 8] for i in range(0, 64, 8)]
    assert capsys.readouterr().out == " ".join(words) + "\n"
