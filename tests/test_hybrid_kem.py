"""Tests for the hybrid KEM X25519 + ML-KEM-768 in Algorithms/hybrid_kem.py (X-Wing)."""
import json
import os
from pathlib import Path

import pytest

from Algorithms import hybrid_kem, ml_kem, x25519

VECTORS = json.loads((Path(__file__).parent / "vectors" / "xwing.json").read_text())["vectors"]


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["seed"][:8])
def test_xwing_test_vectors(v):
    sk, pk = hybrid_kem.keygen(bytes.fromhex(v["seed"]))
    assert sk.hex() == v["sk"]
    assert pk.hex() == v["pk"]
    ss, ct = hybrid_kem.encaps(pk, bytes.fromhex(v["eseed"]))
    assert ct.hex() == v["ct"]
    assert ss.hex() == v["ss"]
    assert hybrid_kem.decaps(sk, ct).hex() == v["ss"]


def test_label_and_sizes():
    assert hybrid_kem.XWING_LABEL.hex() == "5c2e2f2f5e5c"
    sk, pk = hybrid_kem.keygen()
    ss, ct = hybrid_kem.encaps(pk)
    assert (len(sk), len(pk), len(ct), len(ss)) == (32, 1216, 1120, 32)


def test_round_trips():
    sk, pk = hybrid_kem.keygen()
    for _ in range(3):
        ss, ct = hybrid_kem.encaps(pk)
        assert hybrid_kem.decaps(sk, ct) == ss


@pytest.mark.parametrize("position", [0, 500, 1087, 1088, 1119])
def test_modifying_either_component_changes_the_secret(position):
    sk, pk = hybrid_kem.keygen()
    ss, ct = hybrid_kem.encaps(pk)
    modified = bytearray(ct)
    modified[position] ^= 0x04
    assert hybrid_kem.decaps(sk, bytes(modified)) != ss


def test_secret_depends_on_both_shared_secrets():
    sk, pk = hybrid_kem.keygen()
    dk_m, sk_x, ek_m, pk_x = hybrid_kem.expand_decapsulation_key(sk)
    ss, ct = hybrid_kem.encaps(pk)
    ct_m, ct_x = ct[:1088], ct[1088:]
    ss_m = ml_kem.decaps(dk_m, ct_m, ml_kem.ML_KEM_768)
    ss_x = x25519.x25519(sk_x, ct_x)
    assert hybrid_kem.combiner(ss_m, ss_x, ct_x, pk_x) == ss
    # Knowing only one of the two component secrets is not enough.
    assert hybrid_kem.combiner(ss_m, bytes(32), ct_x, pk_x) != ss
    assert hybrid_kem.combiner(bytes(32), ss_x, ct_x, pk_x) != ss


def test_wrong_private_key_gives_a_different_secret():
    _, pk = hybrid_kem.keygen()
    other, _ = hybrid_kem.keygen()
    ss, ct = hybrid_kem.encaps(pk)
    assert hybrid_kem.decaps(other, ct) != ss


def test_wrong_lengths_are_refused():
    sk, pk = hybrid_kem.keygen()
    with pytest.raises(ValueError):
        hybrid_kem.encaps(pk[:-1])
    with pytest.raises(ValueError):
        hybrid_kem.decaps(sk, bytes(1119))
    with pytest.raises(ValueError):
        hybrid_kem.keygen(os.urandom(31))
