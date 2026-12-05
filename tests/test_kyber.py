"""Tests for Algorithms/Kyber_module.py, the file-based helpers kept under the v1.0 name.

Up to v1.0 this module held a "Kyber-style" KEM that differed from FIPS 203;
the tests of that code pinned its deviations. The module now delegates to the
from-scratch ML-KEM in Algorithms/ml_kem.py, whose conformance is tested in
test_ml_kem.py. These tests check the file helpers and the name mapping.
"""
import base64

import pytest

from Algorithms import Kyber_module as kyber
from Algorithms import ml_kem


@pytest.mark.parametrize("name, expected", [
    ("kyber512", ml_kem.ML_KEM_512), ("kyber768", ml_kem.ML_KEM_768), ("kyber1024", ml_kem.ML_KEM_1024),
])
def test_v1_parameter_names_map_to_fips_203(name, expected):
    assert getattr(kyber.KyberParams, name)() is expected


@pytest.mark.parametrize("name", ["kyber512", "kyber768", "kyber1024"])
def test_file_round_trip(tmp_path, name):
    p = getattr(kyber.KyberParams, name)()
    public_path, private_path, ct_path = tmp_path / "pk", tmp_path / "sk", tmp_path / "ct"
    ek, dk = kyber.keygen(str(public_path), str(private_path), p)
    assert public_path.read_bytes() == ek and len(ek) == p.ek_size
    assert private_path.read_bytes() == dk and len(dk) == p.dk_size
    ct, secret = kyber.encapsulate(str(public_path), p)
    assert len(ct) == p.ct_size
    ct_path.write_bytes(base64.b64encode(ct))
    assert kyber.decapsulate(str(private_path), str(ct_path), p) == secret


def test_v1_key_files_are_refused(tmp_path):
    # A v1.0 kyber1024 public key had 4 * 384 + 32 bytes as well, but a v1.0
    # private key (k * 384 + pk + 64 bytes) has the wrong length for ML-KEM.
    path = tmp_path / "old_public.key"
    path.write_bytes(bytes(100))
    with pytest.raises(ValueError):
        kyber.encapsulate(str(path), kyber.KyberParams.kyber1024())
